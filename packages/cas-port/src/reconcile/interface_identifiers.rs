//! Constants, boundary-admitted unit closed-set identifiers, root-targeted observed-fact selectors, admission error, and named admission return aliases for [`super`].

use protocol_products::merkle_commitment::CtMerkle512Root;

/// Single canonical `OutputSlotCustodyMode::PublicMultiUse` slot index in `IdempotencyOutcomeRecord` (`0_u16`).
pub const CAS_RECONCILE_OUTCOME_SLOT_INDEX: u16 = 0;

/// Nonzero leading wire version tag (`1_u8`) matching `CasReconcileOutcomeEncodingVersion::V1::wire_code()`.
pub const CAS_RECONCILE_OUTCOME_ENCODING_VERSION_V1: u8 = 1;

/// Maximum untrusted `BTreeSet<CasProjectPinId>` count admitted during `PinProject` and `UnpinProject` outcome decoding (`4_096`).
pub const MAX_CAS_RECONCILE_PINNED_PROJECTS: usize = 4_096;

/// Pre-parse byte ceiling (`524_288`, `512 KiB`) for persisted `SettledOutputSlot` reconciliation frames within `MAX_OUTCOME_PAYLOAD_BYTE_LENGTH`.
pub const MAX_CAS_RECONCILE_OUTCOME_SLOT_BYTES: usize = 524_288;

/// Exact maximum byte length (`67`) for persisted data-only observed-fact frames (`1`-byte version + `1`-byte op + `1`-byte flag + optional `64`-byte root).
pub const MAX_CAS_RECONCILE_OBSERVED_FACT_BYTES: usize = 67;

/// Internal generic admission return alias shared across unit closed-set boundary helpers in [`super`].
pub(super) type InternalReconcileAdmissionReturn<T> = Result<T, CasReconcileAdmissionError>;

/// Closed identifier naming every boundary-admitted unit closed-set domain in [`super`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CasReconcileDomain {
    /// The [`CasReconcileDomain`] closed set itself (`"domain"`, wire code `1_u8`).
    Domain,
    /// The [`CasReconcileOutcomeEncodingVersion`] closed set (`"outcome_encoding_version"`, wire code `2_u8`).
    OutcomeEncodingVersion,
    /// The [`CasReconcileRetryModeKind`] closed set (`"retry_mode_kind"`, wire code `3_u8`).
    RetryModeKind,
    /// The [`CasReconcileExecutionPath`] closed set (`"execution_path"`, wire code `4_u8`).
    ExecutionPath,
    /// The [`CasReconcileSuccessKind`] closed set (`"success_kind"`, wire code `5_u8`).
    SuccessKind,
    /// The [`CasReconcileFailureKind`] closed set (`"failure_kind"`, wire code `6_u8`).
    FailureKind,
}

/// Two-arm boundary admission outcome for [`CasReconcileDomain`].
pub type CasReconcileDomainAdmissionReturn = Result<CasReconcileDomain, CasReconcileAdmissionError>;

/// Additive binary framing version for persisted CAS reconciliation outcome slots and observed facts (`XA-03`).
///
/// # Examples
///
/// ```
/// // Covers: XA-03, BRANCH-CLOSED-IDENTIFIER-SPELLING, BRANCH-CLOSED-IDENTIFIER-WIRE-CODE, BRANCH-CLOSED-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-CLOSED-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE
/// // Contract: CasReconcileOutcomeEncodingVersion::V1 maps to "v1" and wire code 1_u8 and round-trips boundary admission.
/// // Arrange: CasReconcileOutcomeEncodingVersion::V1.
/// // Act: project name() and wire_code(), then re-admit via try_from_name and try_from_wire_code.
/// // Assert: name equals "v1", wire_code equals 1_u8, and both admissions return Ok(V1).
/// use cas_port::reconcile::{
///     CAS_RECONCILE_OUTCOME_ENCODING_VERSION_V1, CasReconcileAdmissionError,
///     CasReconcileOutcomeEncodingVersion,
/// };
///
/// // Arrange
/// let version = CasReconcileOutcomeEncodingVersion::V1;
///
/// // Act
/// let name = version.name();
/// let code = version.wire_code();
/// let from_name = CasReconcileOutcomeEncodingVersion::try_from_name(name)?;
/// let from_code = CasReconcileOutcomeEncodingVersion::try_from_wire_code(code)?;
///
/// // Assert
/// assert_eq!(name, "v1");
/// assert_eq!(code, CAS_RECONCILE_OUTCOME_ENCODING_VERSION_V1);
/// assert_eq!(from_name, CasReconcileOutcomeEncodingVersion::V1);
/// assert_eq!(from_code, CasReconcileOutcomeEncodingVersion::V1);
/// # Ok::<(), CasReconcileAdmissionError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CasReconcileOutcomeEncodingVersion {
    /// Initial additive binary frame version (`"v1"`, wire code `1_u8`).
    V1,
}

/// Two-arm boundary admission outcome for [`CasReconcileOutcomeEncodingVersion`].
pub type CasReconcileOutcomeEncodingVersionAdmissionReturn =
    Result<CasReconcileOutcomeEncodingVersion, CasReconcileAdmissionError>;

/// Closed identifier classifying [`super::CasReconcileRetryMode`] without storing variant names as text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CasReconcileRetryModeKind {
    /// Probe the CAS service via `ResumeByKey` only without re-running `Fresh` (`"key_only"`, wire code `1_u8`).
    KeyOnly,
    /// Probe via `ResumeByKey` first and re-run `Fresh` exclusively on `UnknownResumeKey` (`"rerun_on_unknown_key"`, wire code `2_u8`).
    RerunOnUnknownKey,
}

/// Two-arm boundary admission outcome for [`CasReconcileRetryModeKind`].
pub type CasReconcileRetryModeKindAdmissionReturn =
    Result<CasReconcileRetryModeKind, CasReconcileAdmissionError>;

/// Closed identifier classifying whether a reclaimed lease resolved directly from `ResumeByKey` or after a fenced `Fresh` re-run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CasReconcileExecutionPath {
    /// Resolved directly from `CasInvocationEnvelope::ResumeByKey` (`"direct_resume"`, wire code `1_u8`).
    DirectResume,
    /// Re-executed `CasInvocationEnvelope::Fresh` under the reclaimed `FencingToken` after `UnknownResumeKey` (`"reran_after_unknown_key"`, wire code `2_u8`).
    ReranAfterUnknownKey,
}

/// Two-arm boundary admission outcome for [`CasReconcileExecutionPath`].
pub type CasReconcileExecutionPathAdmissionReturn =
    Result<CasReconcileExecutionPath, CasReconcileAdmissionError>;

/// Closed identifier classifying [`super::CasReconcileSuccessReturn`] for structured `tracing` events.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CasReconcileSuccessKind {
    /// Reclaimed in-flight lease executed against `ICasPort` and settled in the idempotency store (`"reconciled_committed"`, wire code `1_u8`).
    ReconciledCommitted,
    /// Already-settled `OutputProducts` record replayed directly with zero `ICasPort` call (`"settled_output_replay"`, wire code `2_u8`).
    SettledOutputReplay,
}

/// Two-arm boundary admission outcome for [`CasReconcileSuccessKind`].
pub type CasReconcileSuccessKindAdmissionReturn =
    Result<CasReconcileSuccessKind, CasReconcileAdmissionError>;

/// Closed identifier classifying every arm of [`super::CasReconcileError`] for structured `tracing` events without string matching.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CasReconcileFailureKind {
    /// Requested `CasIdentifier` was unregistered or miskeyed (`"unselected_cas_member"`, wire code `1_u8`).
    UnselectedCasMember,
    /// Requested `IdempotencyStoreIdentifier` was unregistered or miskeyed (`"unselected_store_member"`, wire code `2_u8`).
    UnselectedStoreMember,
    /// Caller supplied a zero observation timestamp (`"zero_observation_timestamp"`, wire code `3_u8`).
    ZeroObservationTimestamp,
    /// Caller supplied a run-level `SagaRun` key instead of an execution stage key (`"saga_run_scope_rejected"`, wire code `4_u8`).
    SagaRunScopeRejected,
    /// Caller requested reconciliation for a side-effect-free read-only CAS operation (`"read_only_operation_rejected"`, wire code `5_u8`).
    ReadOnlyOperationRejected,
    /// Pre-store `accept_cas_forms` refused plan, policy, finality, or input slot forms (`"cas_acceptance"`, wire code `6_u8`).
    CasAcceptance,
    /// Holder store plan lacked `ResumeStageByKey` or `SettleStageOutcome` authority (`"store_holder_permission_missing"`, wire code `7_u8`).
    StoreHolderPermissionMissing,
    /// Store member did not support the CAS member's `SettlementOutcomeRecordVersion` (`"unsupported_store_record_version"`, wire code `8_u8`).
    UnsupportedStoreRecordVersion,
    /// `RerunOnUnknownKey` input or rootless `expected_target_root` failed pre-store validation (`"retry_input_mismatch"`, wire code `9_u8`).
    RetryInputMismatch,
    /// Store `ResumeStageByKey` returned a family or opaque store member error (`"idempotency_store"`, wire code `10_u8`).
    IdempotencyStore,
    /// Store returned an output arm other than the invoked store operation (`"unexpected_store_output_arm"`, wire code `11_u8`).
    UnexpectedStoreOutputArm,
    /// Reclaimed in-flight or settled store record violated reconciliation invariants (`"reclaimed_record_violation"`, wire code `12_u8`).
    ReclaimedRecordViolation,
    /// Definitive CAS refusal or post-effect failure settled as data-only `ObservedServiceSettlement` (`"settled_cas_failure"`, wire code `13_u8`).
    SettledCasFailure,
    /// Reclaimed lease remains unsettled due to pre-effect/ambiguous CAS failure, non-conformant output, or settlement failure (`"unresolved_in_flight"`, wire code `14_u8`).
    UnresolvedInFlight,
}

/// Two-arm boundary admission outcome for [`CasReconcileFailureKind`].
pub type CasReconcileFailureKindAdmissionReturn =
    Result<CasReconcileFailureKind, CasReconcileAdmissionError>;

/// Secret-free boundary admission error returned when boundary text or wire codes fail closed-set validation in [`super`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CasReconcileAdmissionError {
    /// Boundary text matched no canonical spelling in `domain` (raw text is never stored).
    BoundarySpelling {
        /// Closed domain whose spelling admission rejected the input.
        domain: CasReconcileDomain,
    },
    /// Boundary `u8` wire code was `0_u8` or exceeded the declared maximum for `domain`.
    WireCode {
        /// Closed domain whose wire-code admission rejected `wire_code`.
        domain: CasReconcileDomain,
        /// Rejected boundary wire-code byte.
        wire_code: u8,
    },
}

/// Five-variant root-targeted mutating CAS operation subset excluding rootless `EnforceQuotaEviction`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CasRootTargetedOperationKind {
    /// Verified atomic plaintext tarball commit (`"commit_artifact"`).
    CommitArtifact,
    /// Post-refusal-window finalizer (`"finalize_commit"`).
    FinalizeCommit,
    /// Reverse-topological compensation (`"compensate_commit"`).
    CompensateCommit,
    /// Live-project retention pin (`"pin_project"`).
    PinProject,
    /// Live-project retention unpin (`"unpin_project"`).
    UnpinProject,
}

/// Closed validated input sum for [`super::CasObservedFactFrame::from_valid`], making a target root on rootless `EnforceQuotaEviction` unrepresentable by construction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CasValidObservedFactParams {
    /// Root-targeted mutating CAS operation carrying an optional verified `CT-MERKLE-512-4K-V1` target root.
    RootTargeted {
        /// Root-targeted mutating CAS operation kind.
        operation: CasRootTargetedOperationKind,
        /// Optional verified `CT-MERKLE-512-4K-V1` target root recorded as objective non-error identity data.
        target_root: Option<CtMerkle512Root>,
    },
    /// Rootless unpinned plaintext quota eviction (`EnforceQuotaEviction`).
    EnforceQuotaEviction,
}
