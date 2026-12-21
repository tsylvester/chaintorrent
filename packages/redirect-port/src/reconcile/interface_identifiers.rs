//! Durable outcome-slot framing constants, closed-set unit identifiers, and boundary admission error for [`super`].

/// Canonical single-slot index inside [`boundary_wrappers::idempotency_primitives::SettlementOutcomePayload::OutputProducts`] shared across `reconcile_redirect`, `port_substitute`, and `adapter-redirect-npm` (`XA-03`, `SI-07`, `IC-06`).
pub const REDIRECT_OUTCOME_OUTPUT_SLOT_INDEX: u16 = 0_u16;

/// Exact lower byte bound of a [`RedirectOutcomeSlotVersion::V1`] canonical `SettledOutputSlot` payload (`EvmBytes20` user-scoped `PriorAbsent` frame, `203` bytes).
pub const MIN_REDIRECT_SETTLED_SLOT_BYTES: usize = 203_usize;

/// Exact upper byte bound of a [`RedirectOutcomeSlotVersion::V1`] canonical `SettledOutputSlot` payload (`ProtocolBytes64` directory-rooted `PriorPresent` frame, `380` bytes).
pub const MAX_REDIRECT_SETTLED_SLOT_BYTES: usize = 380_usize;

/// Closed identifier naming every unit identifier domain in [`super`] for typed admission refusals (`XA-03`, `SI-07`, `IC-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RedirectReconcileDomain {
    /// The [`RedirectReconcileDomain`] domain itself (`"domain"`, tag `1`).
    Domain,
    /// The [`RedirectOutcomeSlotVersion`] domain (`"outcome_slot_version"`, tag `2`).
    OutcomeSlotVersion,
    /// The [`RedirectReconcileOutcomeKind`] domain (`"outcome_kind"`, tag `3`).
    OutcomeKind,
    /// The [`RedirectReconcileErrorKind`] domain (`"error_kind"`, tag `4`).
    ErrorKind,
}

/// Two-arm boundary admission outcome for [`RedirectReconcileDomain`].
pub type RedirectReconcileDomainReturn =
    Result<RedirectReconcileDomain, RedirectReconcileAdmissionError>;

/// Closed additive-versioned outcome-slot framing version governing [`super::RedirectSettledOutput`] persistence (`XA-03`, `SI-07`, `IC-06`).
///
/// # Examples
///
/// ```
/// // Covers: XA-03, SI-07, IC-06, BRANCH-IDENTIFIER-SPELLING-AND-TAG, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-TAG, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-TAG, BRANCH-SETTLED-OUTPUT-FROM-VALIDATED
/// // Contract: RedirectOutcomeSlotVersion round-trips canonical spelling "v1" and tag 1_u8, refuses unknown spellings and tag 0_u8, and derives a single-slot PublicMultiUse IdempotencyOutcomeRecordForm at slot 0.
/// // Arrange: RedirectOutcomeSlotVersion::V1 alongside unrecognized spelling "v9" and reserved tag 0_u8.
/// // Act: inspect name(), tag(), from_name(), from_tag(), and expected_outcome_record_form().
/// // Assert: "v1" and 1_u8 admit V1, "v9" and 0_u8 return typed RedirectReconcileAdmissionError values, and expected_outcome_record_form carries V1 OutputProducts slot 0 with PublicMultiUse custody.
/// use boundary_wrappers::idempotency_primitives::{
///     OutputSlotCustodyMode, SettlementOutcomeRecordVersion,
/// };
/// use idempotency_store_port::declaration::IdempotencyOutcomeArmForm;
/// use redirect_port::reconcile::{
///     REDIRECT_OUTCOME_OUTPUT_SLOT_INDEX, RedirectOutcomeSlotVersion,
///     RedirectReconcileAdmissionError, RedirectReconcileDomain,
/// };
///
/// // Arrange
/// let version = RedirectOutcomeSlotVersion::V1;
///
/// // Act
/// let by_name = RedirectOutcomeSlotVersion::from_name(version.name())?;
/// let by_tag = RedirectOutcomeSlotVersion::from_tag(version.tag())?;
/// let bad_name = RedirectOutcomeSlotVersion::from_name("v9");
/// let bad_tag = RedirectOutcomeSlotVersion::from_tag(0_u8);
/// let record_form = version.expected_outcome_record_form();
///
/// // Assert
/// assert_eq!(by_name, RedirectOutcomeSlotVersion::V1);
/// assert_eq!(by_tag, RedirectOutcomeSlotVersion::V1);
/// assert_eq!(
///     bad_name,
///     Err(RedirectReconcileAdmissionError::UnrecognizedIdentifierName {
///         domain: RedirectReconcileDomain::OutcomeSlotVersion,
///         unrecognized_name: "v9".to_owned(),
///     })
/// );
/// assert_eq!(
///     bad_tag,
///     Err(RedirectReconcileAdmissionError::OutOfRangeIdentifierTag {
///         domain: RedirectReconcileDomain::OutcomeSlotVersion,
///         tag: 0_u8,
///     })
/// );
/// assert_eq!(
///     record_form.minimum_record_version(),
///     SettlementOutcomeRecordVersion::V1
/// );
/// match record_form.arm_form() {
///     IdempotencyOutcomeArmForm::OutputProducts { output_slots } => {
///         assert_eq!(output_slots.len(), 1);
///         assert_eq!(output_slots[0].slot_index(), REDIRECT_OUTCOME_OUTPUT_SLOT_INDEX);
///         assert_eq!(output_slots[0].custody_mode(), OutputSlotCustodyMode::PublicMultiUse);
///     }
///     IdempotencyOutcomeArmForm::ObservedSettlement { .. } => {
///         return Err("expected OutputProducts arm form".into());
///     }
/// }
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RedirectOutcomeSlotVersion {
    /// Initial canonical fixed-layout redirect settled-output slot frame (`"v1"`, tag `1`).
    V1,
}

/// Two-arm boundary admission outcome for [`RedirectOutcomeSlotVersion`].
pub type RedirectOutcomeSlotVersionReturn =
    Result<RedirectOutcomeSlotVersion, RedirectReconcileAdmissionError>;

/// Closed identifier classifying settled reconciliation outcomes for direct workspace `tracing` events and completer diagnostics (`XA-03`, `SI-07`, `IC-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RedirectReconcileOutcomeKind {
    /// Existing settled `OutputProducts` outcome replayed from the durable idempotency store (`"replayed_output"`, tag `1`).
    ReplayedOutput,
    /// Host settlement observation returned a conformant committed `RedirectOutput` that was settled to the store (`"committed_host_output"`, tag `2`).
    CommittedHostOutput,
    /// Unapplied host transition was re-executed under the reclaimed fencing token and settled to the store (`"re_executed_host_output"`, tag `3`).
    ReExecutedHostOutput,
    /// Objective non-output `ObservedServiceSettlement` fact was committed to the store (`"observed_service_settlement"`, tag `4`).
    ObservedServiceSettlement,
}

/// Two-arm boundary admission outcome for [`RedirectReconcileOutcomeKind`].
pub type RedirectReconcileOutcomeKindReturn =
    Result<RedirectReconcileOutcomeKind, RedirectReconcileAdmissionError>;

/// Closed identifier classifying reconciliation failures for direct workspace `tracing` outcome events (`XA-03`, `SI-07`, `IC-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RedirectReconcileErrorKind {
    /// Target redirect member was missing or miskeyed in `RedirectReconcileDeps::redirect_members` (`"unselected_member"`, tag `1`).
    UnselectedMember,
    /// Caller supplied zero `reconcile_started_at_unix_millis` (`"zero_start_timestamp"`, tag `2`).
    ZeroStartTimestamp,
    /// Pre-store `accept_redirect` refused stage plan parameters or input slot forms (`"acceptance"`, tag `3`).
    Acceptance,
    /// Pre-store borrowed receipt validation rejected authorizing principal, scoped binding, or prior snapshot (`"observe_payload"`, tag `4`).
    ObservePayload,
    /// Payload `prior_snapshot` form disagreed with `input_slot_forms.prior_snapshot` (`"prior_snapshot_form_mismatch"`, tag `5`).
    PriorSnapshotFormMismatch,
    /// Durable idempotency store call returned an `IdempotencyStoreError` (`"idempotency_store"`, tag `6`).
    IdempotencyStore,
    /// Reclaimed in-flight or released single-use custody slots disagreed with declared slot expectations (`"custody_slot_mismatch"`, tag `7`).
    CustodySlotMismatch,
    /// Durable idempotency store returned an unexpected `IdempotencyStoreOutput` arm (`"unexpected_store_output"`, tag `8`).
    UnexpectedStoreOutput,
    /// Persisted settled-output slot decoding or receipt verification failed (`"settled_slot_decode"`, tag `9`).
    SettledSlotDecode,
    /// Redirect port observation or invocation returned a `RedirectError` (`"redirect_port"`, tag `10`).
    RedirectPort,
    /// Host settlement observation failed `RedirectSettlementObservation::verify_receipt` (`"observation_receipt"`, tag `11`).
    ObservationReceipt,
    /// Re-executed redirect output failed `RedirectOutput::verify_receipt` (`"emitted_output_receipt"`, tag `12`).
    EmittedOutputReceipt,
    /// Durable outcome-record assembly failed prior to `SettleStageOutcome` (`"outcome_record_assembly"`, tag `13`).
    OutcomeRecordAssembly,
    /// Settling a `ValueRefusal` as `NoEffectObserved` failed after adapter refusal (`"refusal_settlement"`, tag `14`).
    RefusalSettlement,
}

/// Two-arm boundary admission outcome for [`RedirectReconcileErrorKind`].
pub type RedirectReconcileErrorKindReturn =
    Result<RedirectReconcileErrorKind, RedirectReconcileAdmissionError>;

/// Secret-free boundary identifier-admission error returned when text or `u8` tag decoding fails for a closed identifier in [`super`] (`XA-03`, `SI-07`, `IC-06`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RedirectReconcileAdmissionError {
    /// Boundary text matched no canonical spelling in `domain`.
    UnrecognizedIdentifierName {
        /// Closed identifier domain that rejected `unrecognized_name`.
        domain: RedirectReconcileDomain,
        /// Unrecognized boundary spelling.
        unrecognized_name: String,
    },
    /// Boundary `u8` tag was reserved zero (`0_u8`) or exceeded `domain`'s declared tag ceiling.
    OutOfRangeIdentifierTag {
        /// Closed identifier domain that rejected `tag`.
        domain: RedirectReconcileDomain,
        /// Rejected `u8` tag value.
        tag: u8,
    },
}
