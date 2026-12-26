//! Keystore sealing constants, closed-set substitute state and port-contract check identifiers, uniquely owned `< 128`-byte error enums, and direct two-arm return aliases for [`super`].

use std::future::Future;
use std::pin::Pin;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyPrimitiveError, SettlementOutcomeRecordVersion,
};
use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretWrapperError};
use boundary_wrappers::single_use_wrapper::SingleUseWrapperError;
use idempotency_store_port::acceptance::IdempotencyStoreCompositionRefusal;
use idempotency_store_port::declaration::{
    IdempotencyStoreDeclarationError, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
};
use idempotency_store_port::error::IdempotencyStoreError;
use idempotency_store_port::port_substitute::IdempotencyStoreSubstituteControlError;
use protocol_products::deployment_identity::{DeploymentIdentityError, PrincipalIdFormDescriptor};

use crate::acceptance::CredentialStoreCompositionRefusal;
use crate::call::{
    CredentialStoreConsumerContractError, CredentialStoreProducerContractError,
    MAX_CONTRACT_SAMPLE_COUNT, MIN_CONTRACT_SAMPLE_COUNT,
};
use crate::declaration::{
    CredentialStoreIdentifier, CredentialStoreOperationKind, WRAPPING_KEY_256_BYTE_LENGTH,
    WrappingKeySlotId, WrappingKeySlotLifecycleState, WrappingKeyWidthClass,
};
use crate::error::{CredentialStoreDisposition, CredentialStoreError};
use crate::reconcile::{
    CredentialStoreReconcileError, CredentialStoreReconcileRecoveryClassification,
    CredentialStoreReconcileResolution,
};

use super::interface_contract::{
    CredentialStorePortContractReport, CredentialStorePortContractRunnerDeps,
    CredentialStorePortContractRunnerParams, CredentialStorePortContractRunnerPayload,
    CredentialStoreSubstituteSubjectFactory, PreparedCredentialStoreContractSubject,
};
use super::interface_substitute::{
    CredentialStorePortSubstitute, CredentialStoreSubstituteClockAdvanced,
};

/// `256`-bit (`32`-byte) master sealing key width equal to [`WRAPPING_KEY_256_BYTE_LENGTH`] required by [`CredentialStorePortSubstitute`] and [`CredentialStoreSubstituteSubjectFactory`] (`IW-04`, `CR-07`).
pub const SUBSTITUTE_KEYSTORE_MASTER_SEAL_KEY_BYTES: usize = WRAPPING_KEY_256_BYTE_LENGTH;

/// `128`-bit (`16`-byte) `KMAC256` authentication tag width verified in constant time before unsealing any active wrapping key on `LoadWrappingKey` (`CR-07`).
pub const SUBSTITUTE_KEYSTORE_AUTH_TAG_BYTES: usize = 16_usize;

/// Domain-separated `NIST SP 800-185` `KMAC256` customization isolating stage `InputFingerprintRecord` digests.
pub const SUBSTITUTE_STAGE_FINGERPRINT_CUSTOMIZATION: &[u8] =
    b"chaintorrent.credential-store-substitute.stage-fingerprint.v1";

/// Domain-separated `NIST SP 800-185` `KMAC256` customization isolating counter-mode slot encryption keystream blocks.
pub const SUBSTITUTE_KEYSTORE_STREAM_CUSTOMIZATION: &[u8] =
    b"chaintorrent.credential-store-substitute.seal-stream.v1";

/// Domain-separated `NIST SP 800-185` `KMAC256` customization isolating per-slot `16`-byte authentication tags.
pub const SUBSTITUTE_KEYSTORE_TAG_CUSTOMIZATION: &[u8] =
    b"chaintorrent.credential-store-substitute.seal-tag.v1";

/// Minimum sample count per form admitted by [`super::run_credential_store_port_contract`], refusing vacuous zero-sample runs.
pub const MIN_PORT_CONTRACT_SAMPLE_COUNT: u32 = MIN_CONTRACT_SAMPLE_COUNT;

/// Maximum sample count per form admitted by [`super::run_credential_store_port_contract`], bounding generated keystore invocations.
pub const MAX_PORT_CONTRACT_SAMPLE_COUNT: u32 = MAX_CONTRACT_SAMPLE_COUNT;

/// Strict stack-size upper bound in bytes (`128`) enforced across every owned error enum in [`super`].
pub const MAX_CREDENTIAL_STORE_SUBSTITUTE_ERROR_BYTES: usize = 128_usize;

/// Closed explicit outer-edge operational and fault-injection state of [`CredentialStorePortSubstitute`] (`IW-04`, `CR-07`, `XA-03`).
///
/// # Examples
///
/// ```
/// // Covers: IW-04@v2, CR-07@v2, BRANCH-CLOSED-SET-ORDER, BRANCH-SUBSTITUTE-IDENTIFIER-SPELLING-AND-TAG
/// // Contract: CredentialStoreSubstituteState::ALL orders all seven variants in strictly ascending Ord and tag 1..=7 with canonical snake-case spellings.
/// // Arrange: all variants in CredentialStoreSubstituteState::ALL.
/// // Act: inspect name() and tag() across ALL and verify BTreeSet iteration order.
/// // Assert: tags equal 1..=7, spellings match canonical names, and BTreeSet matches ALL.
/// use std::collections::BTreeSet;
///
/// use credential_store_port::port_substitute::CredentialStoreSubstituteState;
///
/// // Arrange
/// let all = CredentialStoreSubstituteState::ALL;
///
/// // Act
/// let pairs = all.map(|state| (state.name(), state.tag()));
/// let ordered: Vec<CredentialStoreSubstituteState> =
///     all.into_iter().rev().collect::<BTreeSet<_>>().into_iter().collect();
///
/// // Assert
/// assert_eq!(
///     pairs,
///     [
///         ("healthy", 1_u8),
///         ("keychain_locked", 2_u8),
///         ("backend_unavailable_pre_custody", 3_u8),
///         ("access_control_refused_pre_custody", 4_u8),
///         ("ambiguous_before_keystore_mutation", 5_u8),
///         ("ambiguous_after_keystore_mutation", 6_u8),
///         ("post_settlement_failure", 7_u8),
///     ]
/// );
/// assert_eq!(ordered.as_slice(), all.as_slice());
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CredentialStoreSubstituteState {
    /// Unlocked healthy keystore operation (`"healthy"`, tag `1_u8`).
    Healthy,
    /// Locked operating-system keychain refusing custody before effect (`"keychain_locked"`, tag `2_u8`).
    KeychainLocked,
    /// Offline keystore daemon failing before custody (`"backend_unavailable_pre_custody"`, tag `3_u8`).
    BackendUnavailablePreCustody,
    /// Operating-system ACL or entitlement refusal prior to custody (`"access_control_refused_pre_custody"`, tag `4_u8`).
    AccessControlRefusedPreCustody,
    /// In-flight interruption after lease custody but before keystore slot mutation (`"ambiguous_before_keystore_mutation"`, tag `5_u8`).
    AmbiguousBeforeKeystoreMutation,
    /// In-flight interruption after keystore slot mutation but before settlement (`"ambiguous_after_keystore_mutation"`, tag `6_u8`).
    AmbiguousAfterKeystoreMutation,
    /// Post-settlement notification drop after durable outcome settlement (`"post_settlement_failure"`, tag `7_u8`).
    PostSettlementFailure,
}

/// Closed identifier naming each stateful verification check executed by [`super::run_credential_store_port_contract`] (`IW-04`, `CR-07`, `XA-03`).
///
/// # Examples
///
/// ```
/// // Covers: IW-04@v2, CR-07@v2, XA-03@v2, BRANCH-CLOSED-SET-ORDER, BRANCH-SUBSTITUTE-IDENTIFIER-SPELLING-AND-TAG
/// // Contract: CredentialStorePortContractCheck::ALL orders all eight checks in strictly ascending Ord and tag 1..=8 with canonical snake-case spellings.
/// // Arrange: all variants in CredentialStorePortContractCheck::ALL.
/// // Act: inspect name() and tag() across ALL and verify BTreeSet iteration order.
/// // Assert: tags equal 1..=8 with canonical names and BTreeSet matches ALL.
/// use std::collections::BTreeSet;
///
/// use credential_store_port::port_substitute::CredentialStorePortContractCheck;
///
/// // Arrange
/// let all = CredentialStorePortContractCheck::ALL;
///
/// // Act
/// let tags = all.map(CredentialStorePortContractCheck::tag);
/// let names = all.map(CredentialStorePortContractCheck::name);
/// let ordered: Vec<CredentialStorePortContractCheck> =
///     all.into_iter().rev().collect::<BTreeSet<_>>().into_iter().collect();
///
/// // Assert
/// assert_eq!(tags, [1_u8, 2_u8, 3_u8, 4_u8, 5_u8, 6_u8, 7_u8, 8_u8]);
/// assert_eq!(names[0], "producer_and_consumer_baseline_conformance");
/// assert_eq!(
///     names[7],
///     "observed_conflict_data_only_settlement_and_fencing_escalation"
/// );
/// assert_eq!(ordered.as_slice(), all.as_slice());
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CredentialStorePortContractCheck {
    /// Producer and consumer baseline conformance via `crate::call` runners (`"producer_and_consumer_baseline_conformance"`, tag `1_u8`).
    ProducerAndConsumerBaselineConformance,
    /// Confined holder-scope enforcement and cross-principal slot isolation (`"holder_scope_confinement_and_principal_isolation"`, tag `2_u8`).
    HolderScopeConfinementAndPrincipalIsolation,
    /// Provisional write, finalization, active load byte round-trip, and rollback compensation lifecycle (`"provisional_write_finalize_load_and_compensate_lifecycle"`, tag `3_u8`).
    ProvisionalWriteFinalizeLoadAndCompensateLifecycle,
    /// Distinct-slot rotation staging, rollback compensation, premature retirement refusal, and verified retirement erasure (`"distinct_slot_rotation_rollback_and_verified_retirement"`, tag `4_u8`).
    DistinctSlotRotationRollbackAndVerifiedRetirement,
    /// Non-secret `inspect_slot` observations and `CallerFencedLease` superseded-token enforcement (`"non_secret_slot_inspection_and_fencing_enforcement"`, tag `5_u8`).
    NonSecretSlotInspectionAndFencingEnforcement,
    /// `LiveLeaseConflict`, `KeyPayloadMismatch`, and pre-effect `SingleUseWrapper` move recovery (`"live_lease_conflict_key_payload_mismatch_and_pre_effect_recovery"`, tag `6_u8`).
    LiveLeaseConflictKeyPayloadMismatchAndPreEffectRecovery,
    /// Lapsed-lease reconciliation across `ReexecutedOnKeystore`, `ObservedAlreadyApplied`, and `AlreadySettledReplay` plus idempotent `ResumeByKey` replay (`"lapsed_lease_reconcile_reexecute_and_observed_applied"`, tag `7_u8`).
    LapsedLeaseReconcileReexecuteAndObservedApplied,
    /// `SettledObservedConflict` data-only settlement, `ReplayedFailure` replay, and higher-token `ObservedSlotFencingConflict` `EscalateToOperator` classification (`"observed_conflict_data_only_settlement_and_fencing_escalation"`, tag `8_u8`).
    ObservedConflictDataOnlySettlementAndFencingEscalation,
}

/// Uniquely owned secret-free setup error returned by [`CredentialStorePortSubstitute::try_new`] and [`CredentialStoreSubstituteSubjectFactory::try_new`] (`< 128` bytes).
///
/// # Examples
///
/// ```
/// // Covers: IW-04@v2, CR-07@v2, XA-03@v2, BRANCH-SUBSTITUTE-ERROR-SIZE-UNDER-128-BYTES, BRANCH-ERROR-SOURCE-DELEGATION
/// // Contract: All four port_substitute error enums remain strictly below 128 bytes and delegate Error::source only on wrapped upstream variants.
/// // Arrange: std::mem::size_of across all four error enums and CredentialStoreSubstituteSetupError::ZeroInitialTimestamp.
/// // Act: inspect byte sizes and query std::error::Error::source() on ZeroInitialTimestamp.
/// // Assert: every error enum size is strictly less than MAX_CREDENTIAL_STORE_SUBSTITUTE_ERROR_BYTES and ZeroInitialTimestamp reports None.
/// use std::error::Error;
///
/// use credential_store_port::port_substitute::{
///     CredentialStorePortContractError, CredentialStoreSubstituteControlError,
///     CredentialStoreSubstituteMemberError, CredentialStoreSubstituteSetupError,
///     MAX_CREDENTIAL_STORE_SUBSTITUTE_ERROR_BYTES,
/// };
///
/// // Arrange
/// let err = CredentialStoreSubstituteSetupError::ZeroInitialTimestamp;
///
/// // Act
/// let sizes = [
///     std::mem::size_of::<CredentialStoreSubstituteSetupError>(),
///     std::mem::size_of::<CredentialStoreSubstituteControlError>(),
///     std::mem::size_of::<CredentialStoreSubstituteMemberError>(),
///     std::mem::size_of::<CredentialStorePortContractError>(),
/// ];
///
/// // Assert
/// assert!(sizes.into_iter().all(|size| size < MAX_CREDENTIAL_STORE_SUBSTITUTE_ERROR_BYTES));
/// assert!(err.source().is_none());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CredentialStoreSubstituteSetupError {
    /// Initial virtual-clock Unix timestamp was zero (`< MIN_ISSUED_AT_UNIX_MILLIS`).
    ZeroInitialTimestamp,
    /// Master sealing key had a form descriptor other than `32`-byte `SecretFormDescriptor::WrappingKey`.
    InvalidMasterSealKeyForm {
        /// Actual non-secret form descriptor supplied on `keystore_master_seal_key`.
        actual_form: SecretFormDescriptor,
    },
    /// Master sealing key bytes were all zero.
    AllZeroMasterSealKeyMaterial,
    /// Requested `outcome_record_version` was absent from `declaration.supported_outcome_record_versions()`.
    UnsupportedOutcomeRecordVersion {
        /// Keystore member identifier rejecting `record_version`.
        identifier: CredentialStoreIdentifier,
        /// Unsupported settlement outcome record version.
        record_version: SettlementOutcomeRecordVersion,
    },
    /// Initial `confined_holder_scope` changed `keystore_namespace` or authorized principals outside `declaration.holder_scope()`.
    ConfinedScopeExceedsDeclaration {
        /// Keystore namespace declared on `declaration.holder_scope()`.
        declared_namespace: String,
        /// Conflicting keystore namespace supplied on `confined_holder_scope`.
        confined_namespace: String,
        /// Count of principals in `confined_holder_scope` absent from `declaration.holder_scope()`.
        unauthorized_principal_count: usize,
    },
    /// `idempotency_store_params.identifier` disagreed with the backing `IdempotencyStoreDeclaration::identifier()`.
    IdempotencyStoreIdentifierDisagreement {
        /// Store identifier requested in `idempotency_store_params`.
        requested_identifier: IdempotencyStoreIdentifier,
        /// Store identifier declared on the backing `idempotency-store-port` substitute or factory.
        declared_identifier: IdempotencyStoreIdentifier,
    },
    /// `idempotency_store_params.plan_params.admitted_operations()` omitted a required stage-lease or settlement operation.
    MissingRequiredIdempotencyStoreOperation {
        /// Earliest canonical missing operation in `[AcquireStageLease, ResumeStageByKey, SettleStageOutcome]`.
        missing_operation: IdempotencyStoreOperationKind,
    },
    /// Backing `idempotency-store-port` form acceptance refused the stage-lease/settlement wiring.
    IdempotencyStoreAcceptance(Box<IdempotencyStoreCompositionRefusal>),
}

/// Direct two-arm return alias for [`CredentialStorePortSubstitute::try_new`].
pub type CredentialStorePortSubstituteTryNewReturn =
    Result<CredentialStorePortSubstitute, CredentialStoreSubstituteSetupError>;

/// Direct two-arm return alias for [`CredentialStoreSubstituteSubjectFactory::try_new`].
pub type CredentialStoreSubstituteSubjectFactoryTryNewReturn =
    Result<CredentialStoreSubstituteSubjectFactory, CredentialStoreSubstituteSetupError>;

/// Uniquely owned secret-free control error returned by [`CredentialStorePortSubstitute::scope_to_holder`] and [`CredentialStorePortSubstitute::advance_virtual_clock`] (`< 128` bytes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CredentialStoreSubstituteControlError {
    /// Attempted to change `keystore_namespace` or widen `authorized_principals` outside the handle's active holder scope.
    HolderScopeWideningForbidden {
        /// Active confining keystore namespace on the existing handle.
        active_namespace: String,
        /// Requested keystore namespace that attempted widening or lateral switch.
        requested_namespace: String,
        /// Count of requested principals absent from the active holder scope.
        unauthorized_principal_count: usize,
    },
    /// Adding `delta_millis` to `current_unix_millis` overflowed `u64`.
    VirtualClockOverflow {
        /// Current virtual-clock Unix timestamp in milliseconds before the rejected advance.
        current_unix_millis: u64,
        /// Requested advance delta in milliseconds that overflowed `u64`.
        delta_millis: u64,
    },
    /// Backing `IdempotencyStorePortSubstitute::advance_virtual_clock` refused the clock advance.
    BackingStoreClock(IdempotencyStoreSubstituteControlError),
}

/// Direct two-arm return alias for [`CredentialStorePortSubstitute::scope_to_holder`].
pub type ScopeCredentialStoreSubstituteReturn =
    Result<CredentialStorePortSubstitute, CredentialStoreSubstituteControlError>;

/// Direct two-arm return alias for [`CredentialStorePortSubstitute::advance_virtual_clock`].
pub type AdvanceCredentialStoreSubstituteClockReturn =
    Result<CredentialStoreSubstituteClockAdvanced, CredentialStoreSubstituteControlError>;

/// Uniquely owned thread-safe opaque member error boxed inside [`CredentialStoreError`] by [`CredentialStorePortSubstitute`] (`< 128` bytes).
#[derive(Debug, PartialEq, Eq)]
pub enum CredentialStoreSubstituteMemberError {
    /// Simulated operating-system keychain was locked prior to custody.
    KeychainLocked {
        /// Operation kind refused while the keychain was locked.
        operation_kind: CredentialStoreOperationKind,
    },
    /// Simulated operating-system keystore backend was unavailable prior to custody.
    BackendUnavailable {
        /// Operation kind refused while the backend was offline.
        operation_kind: CredentialStoreOperationKind,
    },
    /// Simulated operating-system ACL or entitlement check refused the call prior to custody.
    AccessControlRefused {
        /// Operation kind refused by access control.
        operation_kind: CredentialStoreOperationKind,
    },
    /// Simulated in-flight interruption before or after keystore slot mutation.
    InFlightMutationInterrupted {
        /// Operation kind interrupted in flight.
        operation_kind: CredentialStoreOperationKind,
    },
    /// Simulated post-settlement notification drop after durable outcome settlement.
    PostCommitResponseDropped {
        /// Operation kind whose response was dropped after commit.
        operation_kind: CredentialStoreOperationKind,
    },
    /// Pre-custody `accept_credential_store` refused the stage plan or capability combination.
    CompositionAcceptance(Box<CredentialStoreCompositionRefusal>),
    /// Holder `PrincipalId::decode_receipt` failed at the port boundary.
    PrincipalReceiptDecode(Box<DeploymentIdentityError>),
    /// `Fresh` input `holder_principal` disagreed with `stage_plan_params.holder_principal()`.
    HolderPrincipalValueDisagreement {
        /// Form descriptor of `stage_plan_params.holder_principal()`.
        expected_form: PrincipalIdFormDescriptor,
        /// Form descriptor of `input.holder_principal()`.
        received_form: PrincipalIdFormDescriptor,
    },
    /// Borrow-only receipt inspection or custody-eligibility check failed on a `Fresh` or reclaimed `SingleUseWrapper`.
    WrappingKeyCustodyInspection(SingleUseWrapperError),
    /// Committing a `SingleUseWrapper` into durable custody failed.
    WrappingKeyCommit(SingleUseWrapperError),
    /// Reconstructing a loaded active wrapping key via `SecretWrapper::try_new` failed.
    LoadedSecretConstruction(SecretWrapperError),
    /// Constant-time `16`-byte `KMAC256` authentication tag check failed on an encrypted slot buffer.
    KeystoreCipherIntegrityFailed {
        /// Boxed `64`-byte target wrapping-key slot identifier.
        slot_id: Box<WrappingKeySlotId>,
    },
    /// Target wrapping-key slot was absent on an operation requiring an existing slot.
    SlotNotFound {
        /// Operation kind requiring an occupied slot.
        operation_kind: CredentialStoreOperationKind,
        /// Boxed `64`-byte missing wrapping-key slot identifier.
        slot_id: Box<WrappingKeySlotId>,
    },
    /// Target wrapping-key slot was already occupied when staging a fresh provisional write or rotation.
    SlotAlreadyOccupied {
        /// Staging operation kind encountering an already-occupied slot.
        operation_kind: CredentialStoreOperationKind,
        /// Boxed `64`-byte occupied wrapping-key slot identifier.
        slot_id: Box<WrappingKeySlotId>,
        /// Existing lifecycle state recorded on the occupied slot.
        existing_state: WrappingKeySlotLifecycleState,
    },
    /// Occupied wrapping-key slot held a lifecycle state incompatible with the requested operation.
    IncompatibleSlotLifecycleState {
        /// Operation kind encountering an incompatible slot lifecycle state.
        operation_kind: CredentialStoreOperationKind,
        /// Boxed `64`-byte target wrapping-key slot identifier.
        slot_id: Box<WrappingKeySlotId>,
        /// Actual lifecycle state recorded on the slot.
        actual_state: WrappingKeySlotLifecycleState,
    },
    /// Occupied wrapping-key slot carried a wrapping-key width disagreeing with the stage plan.
    SlotWrappingKeyWidthMismatch {
        /// Operation kind encountering a width mismatch.
        operation_kind: CredentialStoreOperationKind,
        /// Boxed `64`-byte target wrapping-key slot identifier.
        slot_id: Box<WrappingKeySlotId>,
        /// Expected wrapping-key width class from the stage plan.
        expected_width: WrappingKeyWidthClass,
        /// Actual wrapping-key width class stored on the slot.
        actual_width: WrappingKeyWidthClass,
    },
    /// `RetireWrappingKey` required an `Active` replacement slot that was absent or not yet active.
    ReplacementSlotNotActive {
        /// Boxed `64`-byte slot identifier requested for retirement.
        retired_slot_id: Box<WrappingKeySlotId>,
        /// Boxed `64`-byte replacement slot identifier that was not active.
        replacement_slot_id: Box<WrappingKeySlotId>,
        /// Observed lifecycle state of `replacement_slot_id`, or `None` when absent.
        replacement_state: Option<WrappingKeySlotLifecycleState>,
    },
    /// Presented fencing token was strictly older than the slot's recorded fencing token.
    SupersededSlotFencingToken {
        /// Operation kind rejected by monotonic slot fencing.
        operation_kind: CredentialStoreOperationKind,
        /// Boxed `64`-byte fenced wrapping-key slot identifier.
        slot_id: Box<WrappingKeySlotId>,
        /// Stale fencing token presented by the caller.
        presented_token: FencingToken,
        /// Higher fencing token already recorded on the slot.
        recorded_token: FencingToken,
    },
    /// Settled replay outcome record disagreed with supported versions or expected `PublicMultiUse` schema.
    IncompatibleRetainedOutcomeRecord {
        /// Retained outcome record version reported by the backing store.
        record_version: SettlementOutcomeRecordVersion,
        /// Settled fencing token reported on the incompatible outcome record.
        settled_fencing_token: FencingToken,
    },
    /// Backing `call_idempotency_store` returned an `IdempotencyStoreOutput` arm other than the invoked operation.
    UnexpectedIdempotencyStoreResponse {
        /// Backing store operation kind invoked by the substitute.
        expected_operation: IdempotencyStoreOperationKind,
        /// Conflicting backing store operation kind projected from the response.
        actual_operation: IdempotencyStoreOperationKind,
    },
    /// Constructing `InputFingerprintRecord`, `SingleUseCustodySlot`, or `IdempotencyOutcomeRecord` failed validation.
    OutcomeRecordAssembly(Box<IdempotencyStoreDeclarationError>),
    /// Constructing `InputFingerprint`, `SettledOutputSlot`, `ObservedServiceSettlement`, or `SettlementOutcomeEnvelope` failed validation.
    IdempotencyPrimitive(IdempotencyPrimitiveError),
    /// Backing `call_idempotency_store` returned an [`IdempotencyStoreError`] preserved verbatim.
    IdempotencyStore(Box<IdempotencyStoreError>),
}

/// Uniquely owned thread-safe error returned by [`super::run_credential_store_port_contract`] (`< 128` bytes).
#[derive(Debug, PartialEq, Eq)]
pub enum CredentialStorePortContractError {
    /// Requested `sample_count_per_form` fell outside `MIN_PORT_CONTRACT_SAMPLE_COUNT..=MAX_PORT_CONTRACT_SAMPLE_COUNT`.
    SampleCountOutOfBounds {
        /// Out-of-bounds sample count supplied by caller.
        sample_count_per_form: u32,
        /// Inclusive minimum allowed sample count (`1`).
        min_samples: u32,
        /// Inclusive maximum allowed sample count (`64`).
        max_samples: u32,
    },
    /// Requested `initial_unix_millis` was zero (`< MIN_ISSUED_AT_UNIX_MILLIS`).
    ZeroInitialTimestamp,
    /// `ICredentialStorePortContractSubjectFactory::prepare_port_contract_subject` failed.
    SubjectPreparation {
        /// Active port-contract check that failed subject preparation.
        check: CredentialStorePortContractCheck,
        /// Underlying subject preparation error surfaced unchanged.
        source: Box<CredentialStoreError>,
    },
    /// `ICredentialStorePortContractClock::advance_subject_clock` failed.
    ClockAdvancement {
        /// Active port-contract check that failed virtual-clock advancement.
        check: CredentialStorePortContractCheck,
        /// Underlying clock advancement error surfaced unchanged.
        source: Box<CredentialStoreError>,
    },
    /// Baseline `run_credential_store_producer_contract` failed.
    ProducerBaseline(Box<CredentialStoreProducerContractError>),
    /// Baseline `run_credential_store_consumer_contract` failed.
    ConsumerBaseline(Box<CredentialStoreConsumerContractError>),
    /// An expected-valid `call_credential_store` or `ICredentialStorePort` invocation returned `Err`.
    UnexpectedCallFailure {
        /// Active port-contract check encountering the failure.
        check: CredentialStorePortContractCheck,
        /// Keystore operation kind that failed unexpectedly.
        operation_kind: CredentialStoreOperationKind,
        /// Underlying family call error surfaced unchanged.
        source: Box<CredentialStoreError>,
    },
    /// An expected-valid `reconcile_credential_store` invocation returned `Err`.
    UnexpectedReconcileFailure {
        /// Active port-contract check encountering the failure.
        check: CredentialStorePortContractCheck,
        /// Keystore operation kind being reconciled.
        operation_kind: CredentialStoreOperationKind,
        /// Underlying reconciliation error surfaced unchanged.
        source: Box<CredentialStoreReconcileError>,
    },
    /// A supporting `call_idempotency_store` call returned `Err` unexpectedly.
    UnexpectedIdempotencyStoreFailure {
        /// Active port-contract check encountering the failure.
        check: CredentialStorePortContractCheck,
        /// Backing idempotency-store operation kind that failed.
        store_operation: IdempotencyStoreOperationKind,
        /// Underlying idempotency-store error surfaced unchanged.
        source: Box<IdempotencyStoreError>,
    },
    /// An expected refusal probe succeeded instead of returning `Err`.
    ExpectedRefusalMissing {
        /// Active port-contract check expecting a refusal.
        check: CredentialStorePortContractCheck,
        /// Keystore operation kind that succeeded unexpectedly.
        operation_kind: CredentialStoreOperationKind,
    },
    /// A refusal probe returned a [`CredentialStoreDisposition`] other than expected.
    ErrorDispositionMismatch {
        /// Active port-contract check verifying error disposition.
        check: CredentialStorePortContractCheck,
        /// Keystore operation kind whose error disposition disagreed.
        operation_kind: CredentialStoreOperationKind,
        /// Expected failure disposition.
        expected_disposition: CredentialStoreDisposition,
        /// Actual failure disposition returned.
        actual_disposition: CredentialStoreDisposition,
    },
    /// Pre-effect `SingleUseWrapper` move recovery was missing or disagreed with the submitted key bytes.
    UnconsumedInputRecoveryMismatch {
        /// Active port-contract check verifying pre-effect recovery.
        check: CredentialStorePortContractCheck,
        /// Keystore operation kind whose unconsumed input recovery mismatched.
        operation_kind: CredentialStoreOperationKind,
    },
    /// `reconcile_credential_store` returned a [`CredentialStoreReconcileResolution`] other than expected.
    ReconcileResolutionMismatch {
        /// Active port-contract check verifying reconciliation resolution.
        check: CredentialStorePortContractCheck,
        /// Expected reconciliation resolution.
        expected_resolution: CredentialStoreReconcileResolution,
        /// Actual reconciliation resolution returned.
        actual_resolution: CredentialStoreReconcileResolution,
    },
    /// `reconcile_credential_store` error projected a [`CredentialStoreReconcileRecoveryClassification`] other than expected.
    ReconcileRecoveryClassificationMismatch {
        /// Active port-contract check verifying recovery classification.
        check: CredentialStorePortContractCheck,
        /// Expected recovery classification.
        expected_classification: CredentialStoreReconcileRecoveryClassification,
        /// Actual recovery classification returned.
        actual_classification: CredentialStoreReconcileRecoveryClassification,
    },
    /// A stateful keystore slot-lifecycle, round-trip, or inspection invariant failed.
    SlotStateInvariantViolation {
        /// Active port-contract check that detected the invariant violation.
        check: CredentialStorePortContractCheck,
        /// Keystore member identifier under verification.
        identifier: CredentialStoreIdentifier,
        /// Keystore operation kind associated with the invariant violation.
        operation_kind: CredentialStoreOperationKind,
    },
}

/// Direct two-arm return alias for [`super::ICredentialStorePortContractClock::advance_subject_clock`].
pub type AdvanceCredentialStoreContractClockReturn = Result<u64, CredentialStoreError>;

/// Direct two-arm return alias for [`super::ICredentialStorePortContractSubjectFactory::prepare_port_contract_subject`].
pub type PrepareCredentialStoreContractSubjectReturn =
    Result<PreparedCredentialStoreContractSubject, CredentialStoreError>;

/// Direct two-arm return alias for [`super::run_credential_store_port_contract`].
pub type CredentialStorePortContractReturn =
    Result<CredentialStorePortContractReport, CredentialStorePortContractError>;

/// Heap-allocated sendable future returned by [`super::run_credential_store_port_contract`].
pub type CredentialStorePortContractFuture<'a> =
    Pin<Box<dyn Future<Output = CredentialStorePortContractReturn> + Send + 'a>>;

/// Standalone four-slot function pointer signature implemented by [`super::run_credential_store_port_contract`].
pub type CredentialStorePortContractFn = for<'a> fn(
    &'a CredentialStorePortContractRunnerDeps,
    CredentialStorePortContractRunnerParams,
    CredentialStorePortContractRunnerPayload,
) -> CredentialStorePortContractFuture<'a>;
