//! Closed-set reconciliation identifier enums and boundary admission return aliases for [`super`].

use super::interface_errors::SeedHostReconcileValidationError;

pub(super) type InternalIdentifierAdmissionReturn<T> = Result<T, SeedHostReconcileValidationError>;

/// Closed identifier classifying every closed-set identifier domain in [`super`] so boundary refusals never hold domain names as raw text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SeedHostReconcileDomain {
    /// Closed [`SeedHostReconcileDomain`] domain (`"domain"`, wire code `1_u8`).
    Domain,
    /// Closed [`SeedHostReconcileResolutionKind`] domain (`"resolution_kind"`, wire code `2_u8`).
    ResolutionKind,
    /// Closed [`SeedHostReconcileFailureDisposition`] domain (`"failure_disposition"`, wire code `3_u8`).
    FailureDisposition,
    /// Closed [`SeedHostReconcileErrorKind`] domain (`"error_kind"`, wire code `4_u8`).
    ErrorKind,
    /// Closed [`SeedHostStoreRecordIntegrityKind`] domain (`"integrity_kind"`, wire code `5_u8`).
    IntegrityKind,
    /// Closed [`SeedHostReconcileOutputViolationKind`] domain (`"output_violation_kind"`, wire code `6_u8`).
    OutputViolationKind,
}

/// Two-arm boundary admission return alias for [`SeedHostReconcileDomain`].
pub type SeedHostReconcileDomainAdmissionReturn =
    Result<SeedHostReconcileDomain, SeedHostReconcileValidationError>;

/// Closed success-resolution kind distinguishing reclaimed in-flight reconciliation from already-settled replay (`XA-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SeedHostReconcileResolutionKind {
    /// Lapsed in-flight lease reclaimed and reconciled via `ISeedHostPort::invoke` (`"reconciled_in_flight"`, wire code `1_u8`).
    ReconciledInFlight,
    /// Already-settled `OutputProducts` replay returned directly without re-invoking the seed host (`"already_settled_replay"`, wire code `2_u8`).
    AlreadySettledReplay,
}

/// Two-arm boundary admission return alias for [`SeedHostReconcileResolutionKind`].
pub type SeedHostReconcileResolutionKindAdmissionReturn =
    Result<SeedHostReconcileResolutionKind, SeedHostReconcileValidationError>;

/// Closed reconciliation failure disposition separating caller refusals, lease contention, settled replays, transient retries, and operator escalation (`XA-03`).
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v3, BRANCH-IDENTIFIER-CANONICAL-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE, BRANCH-FAILURE-DISPOSITION-ESCALATION-CLASSIFICATION
/// // Contract: SeedHostReconcileFailureDisposition maps canonical snake-case names and nonzero wire codes, fails closed on unknown text or zero wire codes, and returns true from requires_operator_escalation solely on UnresolvableEscalationRequired.
/// // Arrange: CallerOrPlanRefusal and UnresolvableEscalationRequired variants plus invalid name and zero wire code.
/// // Act: call name(), to_string(), wire_code(), try_from_name(), try_from_wire_code(), and requires_operator_escalation().
/// // Assert: canonical name and wire code match independent literals, valid admissions round-trip, unknown text and 0_u8 fail closed under FailureDisposition domain, and only UnresolvableEscalationRequired escalates.
/// use seed_host_port::reconcile::{
///     SeedHostReconcileDomain, SeedHostReconcileFailureDisposition,
///     SeedHostReconcileValidationError,
/// };
///
/// // Arrange
/// let caller = SeedHostReconcileFailureDisposition::CallerOrPlanRefusal;
/// let escalate = SeedHostReconcileFailureDisposition::UnresolvableEscalationRequired;
///
/// // Act
/// let by_name = SeedHostReconcileFailureDisposition::try_from_name("caller_or_plan_refusal")?;
/// let by_code = SeedHostReconcileFailureDisposition::try_from_wire_code(5_u8)?;
/// let bad_name = SeedHostReconcileFailureDisposition::try_from_name("unknown_disp");
/// let bad_code = SeedHostReconcileFailureDisposition::try_from_wire_code(0_u8);
///
/// // Assert
/// assert_eq!(caller.name(), "caller_or_plan_refusal");
/// assert_eq!(caller.to_string(), "caller_or_plan_refusal");
/// assert_eq!(escalate.wire_code(), 5_u8);
/// assert_eq!(by_name, caller);
/// assert_eq!(by_code, escalate);
/// assert!(!caller.requires_operator_escalation());
/// assert!(escalate.requires_operator_escalation());
/// assert_eq!(
///     bad_name,
///     Err(SeedHostReconcileValidationError::UnknownIdentifierName {
///         domain: SeedHostReconcileDomain::FailureDisposition,
///         unrecognized_name: String::from("unknown_disp"),
///     })
/// );
/// assert_eq!(
///     bad_code,
///     Err(SeedHostReconcileValidationError::UnknownWireCode {
///         domain: SeedHostReconcileDomain::FailureDisposition,
///         wire_code: 0_u8,
///     })
/// );
/// # Ok::<(), SeedHostReconcileValidationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SeedHostReconcileFailureDisposition {
    /// Pre-store caller, member-selection, validation, acceptance, or caller-scoped store refusal (`"caller_or_plan_refusal"`, wire code `1_u8`).
    CallerOrPlanRefusal,
    /// Active unexpired lease contention or superseded fencing token (`"contended_or_superseded_lease"`, wire code `2_u8`).
    ContendedOrSupersededLease,
    /// Replay of a previously settled failure or already-settled record conflict (`"already_settled_failure_replay"`, wire code `3_u8`).
    AlreadySettledFailureReplay,
    /// Retryable lapsed-lease, unsettled-record, or transient pre-effect/ambiguous member failure (`"retryable_in_flight_or_transient"`, wire code `4_u8`).
    RetryableInFlightOrTransient,
    /// Unresolvable integrity, output-conformance, payload-mismatch, or post-effect failure requiring operator escalation (`"unresolvable_escalation_required"`, wire code `5_u8`).
    UnresolvableEscalationRequired,
}

/// Two-arm boundary admission return alias for [`SeedHostReconcileFailureDisposition`].
pub type SeedHostReconcileFailureDispositionAdmissionReturn =
    Result<SeedHostReconcileFailureDisposition, SeedHostReconcileValidationError>;

/// Closed discriminant classifying every variant of [`super::SeedHostReconcileError`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SeedHostReconcileErrorKind {
    /// Target `SeedHostIdentifier` was unregistered or miskeyed (`"unselected_member"`, wire code `1_u8`).
    UnselectedMember,
    /// Pre-store reconciliation validation refusal (`"validation"`, wire code `2_u8`).
    Validation,
    /// Pre-store `accept_seed_host` composition refusal (`"acceptance"`, wire code `3_u8`).
    Acceptance,
    /// Propagated `idempotency-store-port` error (`"idempotency_store"`, wire code `4_u8`).
    IdempotencyStore,
    /// Corrupted or inconsistent durable store record (`"store_record_integrity"`, wire code `5_u8`).
    StoreRecordIntegrity,
    /// Propagated `ISeedHostPort::invoke` error alongside reclaimed lease context (`"seed_host_port"`, wire code `6_u8`).
    SeedHostPort,
    /// Post-invoke `SeedHostOutput` form or receipt conformance violation (`"emitted_output_violation"`, wire code `7_u8`).
    EmittedOutputViolation,
}

/// Two-arm boundary admission return alias for [`SeedHostReconcileErrorKind`].
pub type SeedHostReconcileErrorKindAdmissionReturn =
    Result<SeedHostReconcileErrorKind, SeedHostReconcileValidationError>;

/// Closed integrity-violation kind classifying corrupted or inconsistent durable idempotency-store responses (`XA-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SeedHostStoreRecordIntegrityKind {
    /// Store returned an output variant outside `IdempotencyStoreOutput::StageResumedOrReplay` (`"unexpected_store_output_variant"`, wire code `1_u8`).
    UnexpectedStoreOutputVariant,
    /// Reclaimed or replayed record `stage_key` disagreed with requested `payload.stage_key` (`"stage_key_mismatch"`, wire code `2_u8`).
    StageKeyMismatch,
    /// Replayed outcome record namespace disagreed with `params.store_plan_params.namespace()` (`"namespace_mismatch"`, wire code `3_u8`).
    NamespaceMismatch,
    /// Replayed outcome record failed `matches_form(&params.expected_outcome_form)` (`"settled_outcome_form_mismatch"`, wire code `4_u8`).
    SettledOutcomeFormMismatch,
    /// Reclaimed `active_fencing_token` did not strictly advance beyond `previous_lapsed_token` (`"non_monotonic_fencing_grant"`, wire code `5_u8`).
    NonMonotonicFencingGrant,
    /// Reconstructed `in_flight_custody_slots` count disagreed with derived `custodied_input_slots` (`"custody_slot_count_mismatch"`, wire code `6_u8`).
    CustodySlotCountMismatch,
    /// Reconstructed custody slot `slot_index` disagreed with expected zero-based index (`"custody_slot_index_mismatch"`, wire code `7_u8`).
    CustodySlotIndexMismatch,
    /// Reconstructed custody slot form disagreed with expected `SingleUseCustodySlotForm` (`"custody_slot_form_mismatch"`, wire code `8_u8`).
    CustodySlotFormMismatch,
    /// Borrow-only receipt conformance check failed on reconstructed custody payload (`"custody_payload_conformance_failed"`, wire code `9_u8`).
    CustodyPayloadConformanceFailed,
    /// Recorded deduplication identity belonged to a foreign non-seed-host domain (`"foreign_deduplication_domain"`, wire code `10_u8`).
    ForeignDeduplicationDomain,
    /// Recorded `MerkleArtifact` deduplication scheme disagreed with stage `commitment_scheme_id` (`"deduplication_scheme_mismatch"`, wire code `11_u8`).
    DeduplicationSchemeMismatch,
    /// Borrow-only receipt decode failed on recorded `RegistryDeployment` deduplication product (`"deduplication_payload_conformance_failed"`, wire code `12_u8`).
    DeduplicationPayloadConformanceFailed,
    /// Deterministic `SeedHostDeduplicationIdentity` derivation from `payload.stage_key` failed (`"deduplication_identity_derivation_failed"`, wire code `13_u8`).
    DeduplicationIdentityDerivationFailed,
}

/// Two-arm boundary admission return alias for [`SeedHostStoreRecordIntegrityKind`].
pub type SeedHostStoreRecordIntegrityKindAdmissionReturn =
    Result<SeedHostStoreRecordIntegrityKind, SeedHostReconcileValidationError>;

/// Closed post-invoke output-violation kind classifying `SeedHostOutput` form, retention, scope, and receipt failures (`SW-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SeedHostReconcileOutputViolationKind {
    /// Emitted `SeedHostOutput::operation_kind` disagreed with `expected_output_form.operation()` (`"operation_mismatch"`, wire code `1_u8`).
    OperationMismatch,
    /// Required output slot declared on `expected_output_form` was absent from emitted output (`"missing_expected_output_slot"`, wire code `2_u8`).
    MissingExpectedOutputSlot,
    /// Output slot absent from `expected_output_form` was populated in emitted output (`"unexpected_populated_output_slot"`, wire code `3_u8`).
    UnexpectedPopulatedOutputSlot,
    /// Emitted product form descriptor disagreed with `expected_output_form` (`"output_form_descriptor_mismatch"`, wire code `4_u8`).
    OutputFormDescriptorMismatch,
    /// Emitted holding `Provisional` custody state disagreed with `expected_output_form.provisional_on_return()` (`"provisional_custody_state_mismatch"`, wire code `5_u8`).
    ProvisionalCustodyStateMismatch,
    /// Emitted holding violated monotonic `Obligated` retention against `expected_output_form.effective_holding_kind()` (`"effective_holding_kind_mismatch"`, wire code `6_u8`).
    EffectiveHoldingKindMismatch,
    /// `VoluntaryEvicted` emitted a root whose `SeedHostObjectRole` fell outside holder scope or plan filter (`"evicted_root_role_outside_scope"`, wire code `7_u8`).
    EvictedRootRoleOutsideScope,
    /// Owning `protocol-products` `decode_receipt` check failed on an emitted product wrapper (`"product_receipt_decode_failed"`, wire code `8_u8`).
    ProductReceiptDecodeFailed,
}

/// Two-arm boundary admission return alias for [`SeedHostReconcileOutputViolationKind`].
pub type SeedHostReconcileOutputViolationKindAdmissionReturn =
    Result<SeedHostReconcileOutputViolationKind, SeedHostReconcileValidationError>;
