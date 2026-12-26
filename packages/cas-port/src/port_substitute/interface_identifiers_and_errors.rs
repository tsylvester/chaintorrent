//! Public constants, closed unit identifiers, error types, and named two-arm return aliases for [`super`].

use boundary_wrappers::idempotency_primitives::{FencingToken, IdempotencyPrimitiveError};
use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretWrapperError};
use boundary_wrappers::single_use_wrapper::SingleUseWrapperError;
use idempotency_store_port::declaration::IdempotencyStoreDeclarationError;
use idempotency_store_port::error::IdempotencyStoreError;
use idempotency_store_port::port_substitute::{
    IdempotencyStoreSubstituteControlError, IdempotencyStoreSubstituteSetupError,
};
use protocol_products::deployment_identity::DeploymentIdentityError;
use protocol_products::merkle_commitment::{MerkleCodecKind, MerkleCommitmentError};

use crate::call::{CasConsumerContractError, CasProducerContractError};
use crate::declaration::{CasDeclarationError, CasOperationKind};
use crate::error::{CasDisposition, CasError};
use crate::port::CasPortValidationError;
use crate::reconcile::CasReconcileError;

use super::interface_contract::{
    CasPortContractReport, CasSubstituteSubjectFactory, PreparedCasPortContractSubject,
};
use super::interface_substitute::{
    CasPortSubstitute, CasSubstituteClockAdvanced, CasSubstituteLeaseConfigured,
};

/// Default `30`-second in-flight CAS lease window within `[MIN_LEASE_DURATION_MILLIS, MAX_LEASE_DURATION_MILLIS]` (`XA-03`).
pub const CAS_SUBSTITUTE_DEFAULT_LEASE_DURATION_MILLIS: u64 = 30_000;

/// Fixed `256`-bit non-zero `SecretFormDescriptor::DerivedKeyMaterial` key width for deterministic stage-key payload fingerprinting.
pub const CAS_SUBSTITUTE_FINGERPRINT_KEY_BYTES: usize = 32;

/// Non-empty `48`-byte caller context slice within `MAX_CAS_PORT_FINGERPRINT_CONTEXT_BYTES` domain-separating `CasPortSubstitute` payload fingerprints.
pub const CAS_SUBSTITUTE_FINGERPRINT_CONTEXT: &[u8] =
    b"chaintorrent.cas-substitute.stage-fingerprint.v1";

/// Canonical lowercase ASCII holder namespace isolating `IdempotencyStorePortSubstitute` records during lapsed-lease reconciliation checks.
pub const CAS_PORT_CONTRACT_STORE_NAMESPACE: &str = "cas.port_contract.reconcile";

const _: () = assert!(CAS_SUBSTITUTE_FINGERPRINT_CONTEXT.len() == 48);

/// Explicit initial and transitionable outer-edge operational, refusal, and crash states for [`CasPortSubstitute`] without adding mock variants to `CasIdentifier`.
///
/// # Examples
///
/// ```
/// // Covers: PR-04@v3, PR-05@v3, PR-06@v3, XA-03@v3, BRANCH-CLOSED-SET-ORDER, BRANCH-SUBSTITUTE-IDENTIFIER-SPELLING
/// // Contract: CasSubstituteState::ALL and CasPortContractCheck::ALL are strictly ascending under Ord and map each variant to its distinct canonical snake-case spelling.
/// // Arrange: CasSubstituteState::ALL and CasPortContractCheck::ALL.
/// // Act: sort reversed slices via BTreeSet and inspect name() on every variant.
/// // Assert: BTreeSet iteration reproduces ALL identically and every spelling is distinct.
/// use std::collections::BTreeSet;
///
/// use cas_port::port_substitute::{CasPortContractCheck, CasSubstituteState};
///
/// // Arrange
/// let states = CasSubstituteState::ALL;
/// let checks = CasPortContractCheck::ALL;
///
/// // Act
/// let sorted_states: Vec<CasSubstituteState> = states
///     .iter()
///     .copied()
///     .rev()
///     .collect::<BTreeSet<_>>()
///     .into_iter()
///     .collect();
/// let sorted_checks: Vec<CasPortContractCheck> = checks
///     .iter()
///     .copied()
///     .rev()
///     .collect::<BTreeSet<_>>()
///     .into_iter()
///     .collect();
/// let state_names: BTreeSet<&str> = states.iter().map(|s| s.name()).collect();
/// let check_names: BTreeSet<&str> = checks.iter().map(|c| c.name()).collect();
///
/// // Assert
/// assert_eq!(sorted_states.as_slice(), &states);
/// assert_eq!(sorted_checks.as_slice(), &checks);
/// assert_eq!(state_names.len(), states.len());
/// assert_eq!(check_names.len(), checks.len());
/// assert_eq!(CasSubstituteState::Healthy.name(), "healthy");
/// assert_eq!(
///     CasPortContractCheck::LapsedLeaseReconciliationAndCustodySettlement.name(),
///     "lapsed_lease_reconciliation_and_custody_settlement"
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CasSubstituteState {
    /// Normal operational state serving verified commits, local hits, pins, and bounded eviction.
    Healthy,
    /// Pre-custody storage backend offline failure returning `PreEffectFailure` with ticket recovery.
    PreCustodyBackendOffline,
    /// Pre-custody adapter policy rejection returning `ValueRefusal` with ticket recovery.
    PreCustodyPolicyDenied,
    /// Simulated corrupted staged tarball root failing `CommitArtifact` as `MerkleRootMismatch`.
    CorruptStagedTarballRoot,
    /// Simulated symlink entry in staged tarball failing `CommitArtifact` as `SymlinkEntryRejected`.
    SymlinkEntryDetected,
    /// Simulated locked live-project pin table failing `PinProject`/`UnpinProject` as `LiveProjectPinConflict`.
    LiveProjectPinLocked,
    /// Simulated post-custody crash leaving an unsettled `InFlight` lease and returning `AmbiguousInFlightFailure`.
    AmbiguousAfterCustodyCommit,
    /// Simulated dropped response after committing state, returning `AmbiguousInFlightFailure`.
    PostCommitResponseDropped,
    /// Simulated post-effect fault recording a data-only `RevertedOnServiceState` settlement and returning `SettledPostEffectFailure`.
    SettledPostEffectFault,
}

/// Cohesive port-contract subject preparation mode implemented whole by both [`CasPortSubstitute`] and `adapter-cas-filesystem`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CasPortContractSubjectScenario {
    /// Clean initialized CAS root ready for normal verified operations.
    Healthy,
    /// Symlink-contaminated staging environment that `CommitArtifact` must refuse as `SymlinkEntryRejected`.
    SymlinkContaminatedStaging,
}

/// Closed seven-suite port-contract check identifier verified by [`super::run_cas_port_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CasPortContractCheck {
    /// Delegates to `run_cas_producer_contract` and `run_cas_consumer_contract` over isolated prepared subjects.
    BaselineProducerAndConsumerContracts,
    /// Verifies `CT-MERKLE-512-4K-V1` verified commit, root mismatch, incomplete stream, and `Compensable` provisional visibility isolation (`PR-04`).
    AtomicVerifiedCommitAndCompensableVisibility,
    /// Verifies symlink-contaminated staging refusal and exact `SingleUseWrapper` move recovery (`PR-04`).
    ZeroSymlinkRejectionAndSingleUseRecovery,
    /// Verifies offline local hit serving across codecs, hit/miss basis-point accounting, and cross-project reuse (`PR-05`, `PR-06`).
    OfflineLocalHitAndCrossProjectReuse,
    /// Verifies bounded-byte quota refusal, live-project pin protection, LRU eviction order, and non-re-authorizable warnings (`PR-05`).
    QuotaRefusalLruEvictionAndNonReauthorizableWarnings,
    /// Verifies mutating stage-key idempotent replay, key-payload mismatch, unknown resume key, and monotonic fencing authority (`XA-03`).
    KeyIdempotencyFencingAndPayloadMismatch,
    /// Verifies lapsed-lease `reconcile_cas` over `IdempotencyStorePortSubstitute` across direct resume, rerun, replay, and `NoEffectObserved` release (`XA-03`).
    LapsedLeaseReconciliationAndCustodySettlement,
}

/// Closed nine-variant state and policy invariant identifier reported on port-contract assertion violations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CasPortContractInvariant {
    /// Provisional `Compensable` commits remain invisible to `ServeHit`, pinning, and LRU eviction until finalized (`PR-04`).
    ProvisionalVisibilityIsolation,
    /// Local `ServeHit` serves verified tarballs identically across accepted codecs with `LocalRetainedZeroRemoteZeroAuth` and `ZeroSymlinks` (`PR-04`, `PR-06`).
    CrossCodecOfflineHitIntegrity,
    /// Live-project pinned artifacts are never evicted under bounded quota pressure (`PR-05`).
    LiveProjectPinProtection,
    /// Unpinned finalized artifacts evict in deterministic least-recently-used order (`PR-05`).
    LeastRecentlyUsedEvictionOrder,
    /// Evicting unpinned non-re-authorizable plaintext records bounded `NonReauthorizablePlaintextEvicted` warnings (`PR-05`).
    NonReauthorizableWarningAccounting,
    /// Cache policy hit and miss counts produce exact integer basis-point hit rates (`PR-05`).
    BasisPointHitRateAccounting,
    /// Multi-project pinning tracks shared artifacts and cumulative cross-project reuse accurately (`PR-05`).
    CrossProjectReuseAccounting,
    /// Fencing tokens advance monotonically and reject superseded recovery tokens (`XA-03`).
    MonotonicFencingAuthority,
    /// Settled stage keys replay identical outcomes without re-executing mutations (`XA-03`).
    SettledReplayEquivalence,
}

/// Secret-free setup error returned by [`CasPortSubstitute::try_new`] and [`CasSubstituteSubjectFactory::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CasSubstituteSetupError {
    /// Initial virtual-clock timestamp was zero (`< MIN_ISSUED_AT_UNIX_MILLIS`).
    ZeroInitialTimestamp,
    /// Initial lease duration lay outside `[MIN_LEASE_DURATION_MILLIS, MAX_LEASE_DURATION_MILLIS]`.
    LeaseDurationOutOfBounds {
        /// Requested lease duration in milliseconds.
        requested_millis: u64,
        /// Inclusive minimum admitted lease duration in milliseconds.
        min_millis: u64,
        /// Inclusive maximum admitted lease duration in milliseconds.
        max_millis: u64,
    },
    /// Supplied fingerprint key did not match `DerivedKeyMaterial { declared_byte_length: 32 }`.
    InvalidFingerprintKeyForm {
        /// Actual secret form descriptor without exposing raw key bytes.
        actual_form: SecretFormDescriptor,
    },
    /// Supplied `32`-byte fingerprint key material was all zero bytes.
    AllZeroFingerprintKeyMaterial,
}

/// Two-arm construction outcome returned by [`CasPortSubstitute::try_new`].
pub type CasPortSubstituteTryNewReturn = Result<CasPortSubstitute, CasSubstituteSetupError>;

/// Two-arm construction outcome returned by [`CasSubstituteSubjectFactory::try_new`].
pub type CasSubstituteSubjectFactoryTryNewReturn =
    Result<CasSubstituteSubjectFactory, CasSubstituteSetupError>;

/// Secret-free control error returned by [`CasPortSubstitute::advance_virtual_clock`] and [`CasPortSubstitute::configure_lease_duration`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CasSubstituteControlError {
    /// Advancing virtual clock by `delta_millis` overflowed `u64`.
    VirtualClockOverflow {
        /// Current virtual-clock Unix timestamp in milliseconds before advance.
        current_unix_millis: u64,
        /// Requested virtual-clock advance delta in milliseconds.
        delta_millis: u64,
    },
    /// Configured lease duration lay outside `[MIN_LEASE_DURATION_MILLIS, MAX_LEASE_DURATION_MILLIS]`.
    LeaseDurationOutsideBounds {
        /// Requested lease duration in milliseconds.
        requested_millis: u64,
        /// Inclusive minimum admitted lease duration in milliseconds.
        min_millis: u64,
        /// Inclusive maximum admitted lease duration in milliseconds.
        max_millis: u64,
    },
}

/// Two-arm outcome returned by [`CasPortSubstitute::advance_virtual_clock`].
pub type AdvanceCasSubstituteClockReturn =
    Result<CasSubstituteClockAdvanced, CasSubstituteControlError>;

/// Two-arm outcome returned by [`CasPortSubstitute::configure_lease_duration`].
pub type ConfigureCasSubstituteLeaseReturn =
    Result<CasSubstituteLeaseConfigured, CasSubstituteControlError>;

/// Secret-free opaque member error boxed inside [`CasError`] (`CasMemberErrorSource`) by [`CasPortSubstitute`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CasSubstituteMemberError {
    /// Pre-custody storage backend offline refusal.
    StorageBackendOffline {
        /// CAS operation rejected while offline.
        operation: CasOperationKind,
    },
    /// Pre-custody adapter policy refusal.
    AdapterPolicyRejected {
        /// CAS operation rejected by policy.
        operation: CasOperationKind,
    },
    /// Post-custody in-flight commit interrupted under `AmbiguousAfterCustodyCommit`.
    InFlightCommitInterrupted {
        /// Mutating CAS operation left in flight.
        operation: CasOperationKind,
    },
    /// Post-commit response dropped under `PostCommitResponseDropped`.
    PostCommitResponseDropped {
        /// Mutating CAS operation whose committed response was dropped.
        operation: CasOperationKind,
    },
    /// Post-effect settlement fault under `SettledPostEffectFault`.
    PostEffectSettlementFault {
        /// Mutating CAS operation settled as reverted.
        operation: CasOperationKind,
    },
    /// Presented recovery fencing token was strictly below the record's active grant.
    SupersededRecoveryFencingToken {
        /// Presented stale recovery fencing token.
        presented: FencingToken,
        /// Active authoritative fencing token grant on the record.
        current_grant: FencingToken,
    },
    /// Monotonic fencing token sequence reached `u64::MAX` and could not advance.
    FencingSequenceExhausted {
        /// Last issued fencing token prior to exhaustion.
        last_issued_token: FencingToken,
    },
    /// Checked retained or pinned plaintext byte accounting overflowed `u64`.
    ByteAccountingOverflow {
        /// CAS operation triggering byte-accounting overflow.
        operation: CasOperationKind,
    },
    /// Checked lease deadline or clock arithmetic overflowed `u64` or violated timing bounds.
    DeadlineArithmeticOverflow {
        /// Virtual-clock timestamp in Unix milliseconds.
        current_unix_millis: u64,
        /// Lease duration or delta in milliseconds.
        lease_duration_millis: u64,
    },
}

/// Secret-free typed harness error wrapping dependency errors encountered by [`super::run_cas_port_contract`] without lossy string conversion.
#[derive(Debug, PartialEq, Eq)]
pub enum CasPortContractHarnessError {
    /// Boxed [`CasDeclarationError`] from `crate::declaration`.
    CasDeclaration(Box<CasDeclarationError>),
    /// Boxed [`CasPortValidationError`] from `crate::port`.
    CasPortValidation(Box<CasPortValidationError>),
    /// [`SecretWrapperError`] from `boundary_wrappers::secret_wrapper`.
    SecretWrapper(SecretWrapperError),
    /// [`SingleUseWrapperError`] from `boundary_wrappers::single_use_wrapper`.
    SingleUseWrapper(SingleUseWrapperError),
    /// [`IdempotencyPrimitiveError`] from `boundary_wrappers::idempotency_primitives`.
    IdempotencyPrimitive(IdempotencyPrimitiveError),
    /// Boxed [`DeploymentIdentityError`] from `protocol_products::deployment_identity`.
    DeploymentIdentity(Box<DeploymentIdentityError>),
    /// Boxed [`MerkleCommitmentError`] from `protocol_products::merkle_commitment`.
    MerkleCommitment(Box<MerkleCommitmentError>),
    /// Boxed [`IdempotencyStoreDeclarationError`] from `idempotency_store_port::declaration`.
    StoreDeclaration(Box<IdempotencyStoreDeclarationError>),
    /// Boxed [`IdempotencyStoreError`] from `idempotency_store_port::error`.
    StoreCall(Box<IdempotencyStoreError>),
    /// [`IdempotencyStoreSubstituteSetupError`] from `idempotency_store_port::port_substitute`.
    StoreSubstituteSetup(IdempotencyStoreSubstituteSetupError),
    /// Boxed [`IdempotencyStoreSubstituteControlError`] from `idempotency_store_port::port_substitute`.
    StoreSubstituteControl(Box<IdempotencyStoreSubstituteControlError>),
}

/// Secret-free uniquely owned violation error returned by [`super::run_cas_port_contract`].
#[derive(Debug, PartialEq, Eq)]
pub enum CasPortContractViolation {
    /// `params.seeded_cases` was zero.
    ZeroSeededCasesConfigured,
    /// `params.initial_unix_millis` was zero (`< MIN_ISSUED_AT_UNIX_MILLIS`).
    ZeroInitialTimestampConfigured,
    /// `params.lease_duration_millis` lay outside `[MIN_LEASE_DURATION_MILLIS, MAX_LEASE_DURATION_MILLIS]`.
    LeaseDurationConfiguration {
        /// Requested lease duration in milliseconds.
        requested_millis: u64,
        /// Inclusive minimum admitted lease duration in milliseconds.
        min_millis: u64,
        /// Inclusive maximum admitted lease duration in milliseconds.
        max_millis: u64,
    },
    /// `payload.verified_tarball_fixtures` was empty.
    EmptyVerifiedTarballFixtures,
    /// An accepted root-form `codec_kind` lacked required distinct fixture coverage in `payload.verified_tarball_fixtures`.
    MissingAcceptedCodecFixture {
        /// Accepted Merkle codec missing required verified fixtures.
        codec_kind: MerkleCodecKind,
    },
    /// Delegated `run_cas_producer_contract` failed.
    ProducerBaseline(Box<CasProducerContractError>),
    /// Delegated `run_cas_consumer_contract` failed.
    ConsumerBaseline(Box<CasConsumerContractError>),
    /// Preparing an isolated contract subject failed.
    SubjectPreparation {
        /// Active port-contract check during subject preparation.
        check: CasPortContractCheck,
        /// Preserved [`CasError`] returned by the subject factory.
        source: Box<CasError>,
    },
    /// Advancing the subject virtual clock failed.
    ClockAdvancement {
        /// Active port-contract check during clock advancement.
        check: CasPortContractCheck,
        /// Preserved [`CasError`] returned by the clock driver.
        source: Box<CasError>,
    },
    /// Internal idempotency-store or product harness setup/execution failed.
    IdempotencyStoreHarness {
        /// Active port-contract check during harness execution.
        check: CasPortContractCheck,
        /// Preserved typed [`CasPortContractHarnessError`].
        source: Box<CasPortContractHarnessError>,
    },
    /// An expected-valid `call_cas` or `ICasPort::invoke` call returned `Err`.
    UnexpectedCasCallError {
        /// Active port-contract check.
        check: CasPortContractCheck,
        /// CAS operation invoked.
        operation: CasOperationKind,
        /// Preserved [`CasError`] returned by the subject.
        source: Box<CasError>,
    },
    /// An expected-valid `reconcile_cas` call returned `Err`.
    UnexpectedReconcileError {
        /// Active port-contract check.
        check: CasPortContractCheck,
        /// Preserved [`CasReconcileError`].
        source: Box<CasReconcileError>,
    },
    /// An expected refusal succeeded instead of returning `Err`.
    ExpectedRefusalMissing {
        /// Active port-contract check.
        check: CasPortContractCheck,
        /// CAS operation expected to fail.
        operation: CasOperationKind,
    },
    /// An expected refusal diverged in [`CasDisposition`] or refusal detail.
    RefusalDispositionOrDetailMismatch {
        /// Active port-contract check.
        check: CasPortContractCheck,
        /// CAS operation that returned a mismatched refusal.
        operation: CasOperationKind,
        /// Expected concrete-independent failure disposition.
        expected_disposition: CasDisposition,
        /// Actual failure disposition returned by the subject.
        actual_disposition: CasDisposition,
    },
    /// Pre-effect or `NoEffectObserved` `SingleUseWrapper` move recovery failed constant-time equality.
    SingleUseTicketRecoveryMismatch {
        /// Active port-contract check.
        check: CasPortContractCheck,
        /// CAS operation whose single-use ticket recovery failed.
        operation: CasOperationKind,
    },
    /// Subject output or policy state violated a closed [`CasPortContractInvariant`].
    StateOrPolicyInvariantViolation {
        /// Active port-contract check.
        check: CasPortContractCheck,
        /// CAS operation on which the invariant failed.
        operation: CasOperationKind,
        /// Violated closed contract invariant identifier.
        invariant: CasPortContractInvariant,
    },
}

/// Direct two-arm return alias for [`super::run_cas_port_contract`].
pub type CasPortContractRunnerReturn = Result<CasPortContractReport, CasPortContractViolation>;

/// Two-arm return alias for [`super::ICasPortContractClock::advance_subject_clock`].
pub type AdvanceCasContractClockReturn = Result<u64, Box<CasError>>;

/// Two-arm return alias for [`super::ICasPortContractSubjectFactory::prepare_port_contract_subject`].
pub type PrepareCasPortContractSubjectReturn =
    Result<PreparedCasPortContractSubject, Box<CasError>>;

const _: () = assert!(std::mem::size_of::<CasSubstituteSetupError>() < 128);
const _: () = assert!(std::mem::size_of::<CasSubstituteControlError>() < 128);
const _: () = assert!(std::mem::size_of::<CasSubstituteMemberError>() < 128);
const _: () = assert!(std::mem::size_of::<CasPortContractHarnessError>() < 128);
const _: () = assert!(std::mem::size_of::<CasPortContractViolation>() < 128);
