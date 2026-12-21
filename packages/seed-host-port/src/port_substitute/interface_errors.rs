//! Uniquely owned secret-free setup, control, opaque member, and port-contract error enums and named two-arm return aliases for [`super`].

use boundary_wrappers::idempotency_primitives::{FencingToken, StageIdempotencyKey};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use idempotency_store_port::declaration::IdempotencyStoreDeclarationError;
use idempotency_store_port::error::IdempotencyStoreError;
use idempotency_store_port::port_substitute::{
    IdempotencyStoreSubstituteControlError, IdempotencyStoreSubstituteSetupError,
    SubstituteClockAdvanced,
};
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleRoot};

use crate::acceptance::SeedHostCompositionRefusal;
use crate::call::SeedHostContractError;
use crate::declaration::{
    SeedHostAuthorityScope, SeedHostCapacityQuota, SeedHostDeclarationError,
    SeedHostDeduplicationIdentity, SeedHostHoldingKind, SeedHostHoldingRecord, SeedHostIdentifier,
    SeedHostObjectRole, SeedHostOperationKind,
};
use crate::error::{SeedHostBoundaryError, SeedHostDisposition, SeedHostError};
use crate::reconcile::SeedHostReconcileError;

use super::interface_contract::{SeedHostPortContractReport, SeedHostSubstituteHarness};
use super::interface_identifiers::{
    SeedHostChallengeSimulationMode, SeedHostPortContractCheck, SeedHostSubstituteDomain,
};
use super::interface_substitute::{ChallengeSimulationConfigured, SeedHostPortSubstitute};

/// Uniquely owned secret-free setup and identifier-admission error returned by [`SeedHostPortSubstitute::try_new`], [`SeedHostSubstituteHarness::try_new`], and boundary identifier admissions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SeedHostSubstituteSetupError {
    /// Boundary text matched no canonical lowercase snake-case spelling in `domain`.
    UnknownIdentifierName {
        /// Closed identifier domain rejecting `unrecognized_name`.
        domain: SeedHostSubstituteDomain,
        /// Unrecognized boundary spelling.
        unrecognized_name: String,
    },
    /// Boundary `u8` wire code matched no variant in `domain` (including `0_u8`).
    UnknownWireCode {
        /// Closed identifier domain rejecting `wire_code`.
        domain: SeedHostSubstituteDomain,
        /// Unrecognized `u8` wire code.
        wire_code: u8,
    },
    /// Initial virtual-clock Unix timestamp was `0_u64` (`< MIN_ISSUED_AT_UNIX_MILLIS`).
    ZeroInitialTimestamp,
    /// Digest/wrapping secret did not carry `SecretFormDescriptor::WrappingKey { declared_byte_length: 32 }`.
    InvalidDigestSecretForm {
        /// Actual [`SecretFormDescriptor`] carried by the rejected secret wrapper.
        actual_form: SecretFormDescriptor,
    },
    /// `32`-byte `WrappingKey` carried degenerate all-zero secret material.
    AllZeroDigestSecretMaterial,
    /// Upstream [`IdempotencyStoreSubstituteSetupError`] surfaced unchanged via `Error::source`.
    IdempotencyStoreSetup(IdempotencyStoreSubstituteSetupError),
    /// Upstream [`IdempotencyStoreSubstituteControlError`] surfaced unchanged via `Error::source`.
    IdempotencyStoreControl(IdempotencyStoreSubstituteControlError),
    /// Upstream [`IdempotencyStoreDeclarationError`] surfaced unchanged via `Error::source`.
    IdempotencyDeclaration(IdempotencyStoreDeclarationError),
}

/// Direct two-arm return alias for [`SeedHostPortSubstitute::try_new`].
pub type SeedHostPortSubstituteTryNewReturn =
    Result<SeedHostPortSubstitute, SeedHostSubstituteSetupError>;

/// Direct two-arm return alias for [`SeedHostSubstituteHarness::try_new`].
pub type SeedHostSubstituteHarnessTryNewReturn =
    Result<SeedHostSubstituteHarness, SeedHostSubstituteSetupError>;

/// Uniquely owned secret-free control error returned by scoping, challenge-simulation, resuming-transfer staging, and virtual-clock advancement methods on [`SeedHostPortSubstitute`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SeedHostSubstituteControlError {
    /// Attempted to derive a scoped handle under a different [`SeedHostIdentifier`].
    MemberIdentifierMismatch {
        /// Existing bound [`SeedHostIdentifier`].
        expected_member_id: SeedHostIdentifier,
        /// Conflicting requested [`SeedHostIdentifier`].
        requested_member_id: SeedHostIdentifier,
    },
    /// Attempted to widen or laterally shift an already-scoped handle's [`SeedHostAuthorityScope`].
    AuthorityScopeWideningForbidden {
        /// Existing holder-scoped authority bounds.
        existing_scope: Box<SeedHostAuthorityScope>,
        /// Requested authority bounds rejected to enforce least authority.
        requested_scope: Box<SeedHostAuthorityScope>,
    },
    /// Targeted [`SeedHostObjectRole`] lies outside the handle's authority scope.
    ObjectRoleOutsideAuthorityScope {
        /// Out-of-scope object role.
        object_role: SeedHostObjectRole,
    },
    /// Targeted [`SeedHostHoldingKind`] lies outside the handle's authority scope.
    HoldingKindOutsideAuthorityScope {
        /// Out-of-scope holding retention kind.
        holding_kind: SeedHostHoldingKind,
    },
    /// Targeted [`CommitmentSchemeId`] lies outside the handle's authority scope.
    CommitmentSchemeOutsideAuthorityScope {
        /// Out-of-scope Merkle commitment scheme.
        scheme_id: CommitmentSchemeId,
    },
    /// Staging an incomplete `ResumingTransfer` record would overflow or exceed the authority scope's `max_capacity_quota`.
    ResumingTransferExceedsAuthorityQuota {
        /// Authority scope's maximum byte-capacity quota ceiling.
        max_capacity_quota: SeedHostCapacityQuota,
        /// Currently held total bytes prior to staging.
        current_total_bytes: u64,
        /// Candidate resuming-transfer byte extent that exceeded `max_capacity_quota`.
        additional_bytes: u64,
    },
    /// A holding already exists for `(object_role, target_root)` (or collides across roles on `target_root`).
    HoldingAlreadyPresentForResumingStage {
        /// Target object role of the rejected resuming-transfer stage.
        object_role: SeedHostObjectRole,
        /// Existing `64`-byte Merkle root colliding with the staging request.
        target_root: MerkleRoot,
    },
    /// Upstream [`IdempotencyStoreSubstituteControlError`] surfaced unchanged via `Error::source`.
    IdempotencyStoreControl(IdempotencyStoreSubstituteControlError),
    /// Upstream [`SeedHostDeclarationError`] surfaced unchanged via `Error::source`.
    Declaration(SeedHostDeclarationError),
}

/// Direct two-arm return alias for [`SeedHostPortSubstitute::scope_authority`].
pub type ScopeSubstituteAuthorityReturn =
    Result<SeedHostPortSubstitute, SeedHostSubstituteControlError>;

/// Direct two-arm return alias for [`SeedHostPortSubstitute::configure_challenge_simulation`].
pub type ConfigureChallengeSimulationReturn =
    Result<ChallengeSimulationConfigured, SeedHostSubstituteControlError>;

/// Direct two-arm return alias for [`SeedHostPortSubstitute::stage_resuming_transfer`].
pub type StageResumingTransferReturn =
    Result<SeedHostHoldingRecord, SeedHostSubstituteControlError>;

/// Direct two-arm return alias for [`SeedHostPortSubstitute::advance_virtual_clock`].
pub type AdvanceSeedHostClockReturn =
    Result<SubstituteClockAdvanced, SeedHostSubstituteControlError>;

/// Uniquely owned, `!Clone`, secret-free opaque member error boxed inside [`crate::error::SeedHostErrorCause::MemberSource`] by [`SeedHostPortSubstitute`].
#[derive(Debug, PartialEq, Eq)]
pub enum SeedHostSubstituteMemberError {
    /// Simulated outer-edge backend offline failure (`PreEffectUnavailable`).
    ServiceBackendOffline {
        /// Seed-host operation rejected ahead of custody mutation.
        operation: SeedHostOperationKind,
    },
    /// Simulated outer-edge or observed-no-effect policy rejection (`PreEffectValueRejected` or `ObservedNoEffectRefusal`).
    ServicePolicyRejected {
        /// Seed-host operation rejected by service policy.
        operation: SeedHostOperationKind,
    },
    /// Simulated in-flight interruption after lease grant leaving unsettled custody for reconciliation (`AmbiguousInFlightAfterLeaseGrant`).
    InFlightMutationInterrupted {
        /// Interrupted irreversible seed-host operation.
        operation: SeedHostOperationKind,
        /// Stage idempotency key whose lease remains unsettled in durable custody.
        stage_key: StageIdempotencyKey,
        /// Active authoritative fencing token granted before interruption.
        fencing_token: FencingToken,
    },
    /// Simulated dropped response after committed holding mutation and durable settlement (`PostSettlementResponseDropped`).
    PostSettlementNotificationDropped {
        /// Settled irreversible seed-host operation whose response was dropped.
        operation: SeedHostOperationKind,
        /// Stage idempotency key of the settled record.
        stage_key: StageIdempotencyKey,
        /// Authoritative fencing token under which settlement committed.
        fencing_token: FencingToken,
    },
    /// Reconciled `SeedHostLeaseContext::deduplication_identity` disagreed with the pending stage's derived deduplication identity.
    LeaseDeduplicationIdentityMismatch {
        /// Stage idempotency key under reconciliation.
        stage_key: StageIdempotencyKey,
        /// Expected deterministic `64`-byte external deduplication identity.
        expected_identity: SeedHostDeduplicationIdentity,
        /// Conflicting deduplication identity presented on `lease_context`.
        presented_identity: SeedHostDeduplicationIdentity,
    },
    /// Monotonic LRU access sequence counter reached `u64::MAX` and cannot advance.
    LruSequenceExhausted {
        /// Last LRU sequence value recorded prior to exhaustion.
        last_sequence: u64,
    },
    /// Durable idempotency store reported a settled output replay whose corresponding in-memory `SeedHostOutput` entry was missing.
    SettledOutputRecordMissing {
        /// Stage idempotency key lacking its paired in-memory settled output record.
        stage_key: StageIdempotencyKey,
    },
    /// Underlying [`IdempotencyStoreError`] preserved unchanged via `Error::source`.
    IdempotencyStore(Box<IdempotencyStoreError>),
}

/// Uniquely owned, `!Clone`, secret-free typed violation error returned by [`super::run_seed_host_port_contract`].
#[derive(Debug, PartialEq, Eq)]
pub enum SeedHostPortContractError {
    /// Runner received an empty `entry_modes` set.
    EmptyEntryModes,
    /// Runner received `proptest_cases == 0`.
    ZeroProptestCases,
    /// Runner received `initial_unix_millis == 0_u64` (`< MIN_ISSUED_AT_UNIX_MILLIS`).
    ZeroInitialTimestamp,
    /// Upstream [`SeedHostDeclarationError`] surfaced unchanged via `Error::source`.
    Declaration(SeedHostDeclarationError),
    /// Upstream [`SeedHostCompositionRefusal`] surfaced unchanged via `Error::source`.
    Composition(SeedHostCompositionRefusal),
    /// Upstream [`SeedHostBoundaryError`] surfaced unchanged via `Error::source`.
    Boundary(SeedHostBoundaryError),
    /// Delegated `crate::call` producer or consumer baseline contract check failed.
    BaselineContract(SeedHostContractError),
    /// Subject factory failed to prepare an isolated port-contract subject.
    SubjectPreparation {
        /// Active [`SeedHostPortContractCheck`] during which preparation failed.
        check: SeedHostPortContractCheck,
        /// Underlying [`SeedHostError`] preserved unchanged via `Error::source`.
        source: Box<SeedHostError>,
    },
    /// Subject factory failed to materialize a coherent Merkle object fixture.
    MerkleFixture {
        /// Active [`SeedHostPortContractCheck`] during which fixture materialization failed.
        check: SeedHostPortContractCheck,
        /// Underlying [`SeedHostContractError`] preserved unchanged via `Error::source`.
        source: Box<SeedHostContractError>,
    },
    /// Subject virtual clock controller failed to advance time.
    ClockAdvancement {
        /// Active [`SeedHostPortContractCheck`] during which clock advancement failed.
        check: SeedHostPortContractCheck,
        /// Underlying [`SeedHostError`] preserved unchanged via `Error::source`.
        source: Box<SeedHostError>,
    },
    /// Fault injector failed to stage a custody-challenge fault.
    ChallengeFaultInjection {
        /// Active [`SeedHostPortContractCheck`] staging the fault.
        check: SeedHostPortContractCheck,
        /// Target [`SeedHostChallengeSimulationMode`] requested on the injector.
        mode: SeedHostChallengeSimulationMode,
        /// Underlying [`SeedHostError`] preserved unchanged via `Error::source`.
        source: Box<SeedHostError>,
    },
    /// Fault injector failed to toggle post-lease stage interruption.
    StageInterruption {
        /// Active [`SeedHostPortContractCheck`] toggling interruption.
        check: SeedHostPortContractCheck,
        /// Underlying [`SeedHostError`] preserved unchanged via `Error::source`.
        source: Box<SeedHostError>,
    },
    /// `DeterministicPackageCheck` profile observed `PreparedSeedHostContractSubject::fault_injector == None`.
    MissingFaultInjectorInDeterministicCheck {
        /// Active [`SeedHostPortContractCheck`] requiring deterministic fault injection.
        check: SeedHostPortContractCheck,
    },
    /// Expected-valid seed-host port or family call returned an unexpected [`SeedHostError`].
    UnexpectedPortFailure {
        /// Active [`SeedHostPortContractCheck`] observing the failure.
        check: SeedHostPortContractCheck,
        /// Seed-host operation that failed unexpectedly.
        operation: SeedHostOperationKind,
        /// Underlying [`SeedHostError`] preserved unchanged via `Error::source`.
        source: Box<SeedHostError>,
    },
    /// Lapsed-lease reconciliation through [`crate::reconcile::reconcile_seed_host`] failed unexpectedly.
    ReconciliationFailure {
        /// Active [`SeedHostPortContractCheck`] observing the reconciliation failure.
        check: SeedHostPortContractCheck,
        /// Underlying [`SeedHostReconcileError`] preserved unchanged via `Error::source`.
        source: Box<SeedHostReconcileError>,
    },
    /// An invocation required to fail closed succeeded instead.
    ExpectedRefusalMissing {
        /// Active [`SeedHostPortContractCheck`] expecting refusal.
        check: SeedHostPortContractCheck,
        /// Seed-host operation that unexpectedly succeeded.
        operation: SeedHostOperationKind,
    },
    /// An expected refusal diverged in `(SeedHostDisposition, SeedHostRefusalDetail)`.
    RefusalDispositionOrDetailMismatch {
        /// Active [`SeedHostPortContractCheck`] observing the mismatch.
        check: SeedHostPortContractCheck,
        /// Seed-host operation returning the mismatched refusal.
        operation: SeedHostOperationKind,
        /// Expected [`SeedHostDisposition`].
        expected_disposition: SeedHostDisposition,
        /// Actual [`SeedHostDisposition`] returned by the subject.
        actual_disposition: SeedHostDisposition,
    },
    /// A pre-effect refusal dropped or altered an unconsumed [`crate::declaration::SeedHostSingleUseTicket`].
    SingleUseTicketRecoveryMismatch {
        /// Active [`SeedHostPortContractCheck`] checking ticket move recovery.
        check: SeedHostPortContractCheck,
        /// Seed-host operation whose error failed ticket move recovery.
        operation: SeedHostOperationKind,
    },
    /// A multi-homed sharing, retention, eviction, archive-visibility, Option C1 Merkle, or monotonic-fencing invariant failed.
    ProtocolStateInvariantViolation {
        /// Active [`SeedHostPortContractCheck`] observing the invariant violation.
        check: SeedHostPortContractCheck,
        /// Seed-host operation whose returned state violated the protocol invariant.
        operation: SeedHostOperationKind,
    },
}

/// Direct two-arm return alias for [`super::run_seed_host_port_contract`].
pub type SeedHostPortContractReturn = Result<SeedHostPortContractReport, SeedHostPortContractError>;
