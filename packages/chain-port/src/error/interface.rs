//! Public `KMAC256` domain-customization constants, seven wire-coded closed identifier enums, [`ChainReceiptSlot`], five narrowed closed-set subsets, and boundary admission, invariant-violation, and digest error types for [`super`].

use boundary_wrappers::secret_wrapper::SecretWrapperError;

use crate::declaration::{ChainCrossSlotRelation, ChainInputSlot, ChainOutputSlot};

/// Non-empty `39`-byte `NIST SP 800-185` `KMAC256` domain-customization tag isolating `chain-port/error` keyed digests (`<= MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH`).
pub const CHAIN_ERROR_KEYED_DIGEST_CUSTOMIZATION: &[u8] =
    b"chaintorrent.chain-port.error.digest.v1";

/// Fixed `5`-byte wire-code header width `[disposition, member_or_zero, operation, refusal_kind_or_zero, recovery_action]` in [`super::ChainError::keyed_digest`] transcripts.
pub const CHAIN_ERROR_DIGEST_HEADER_BYTES: usize = 5;

/// Closed identifier naming every wire-coded closed-set domain in [`super`] for typed boundary refusals (`1_u8..=7_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainErrorDomain {
    /// Domain identifier set itself (`"domain"`, wire code `1_u8`).
    Domain,
    /// Closed [`ChainDisposition`] set (`"disposition"`, wire code `2_u8`).
    Disposition,
    /// Closed [`ChainSafeRecoveryAction`] set (`"safe_recovery_action"`, wire code `3_u8`).
    SafeRecoveryAction,
    /// Closed [`ChainReceiptSlotKind`] set (`"receipt_slot_kind"`, wire code `4_u8`).
    ReceiptSlotKind,
    /// Closed [`ChainQuorumFailureKind`] set (`"quorum_failure"`, wire code `5_u8`).
    QuorumFailure,
    /// Closed [`ChainRefusalKind`] set (`"refusal_kind"`, wire code `6_u8`).
    RefusalKind,
    /// Closed [`ServiceDeclarationFailureKind`] set (`"service_declaration_failure"`, wire code `7_u8`).
    ServiceDeclarationFailure,
}

/// Two-arm boundary admission return type for [`ChainErrorDomain`].
pub type ChainErrorDomainAdmissionReturn = Result<ChainErrorDomain, ChainErrorDomainAdmissionError>;

/// Secret-free boundary text and wire-code admission refusal across every wire-coded closed identifier in [`super`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ChainErrorDomainAdmissionError {
    /// Boundary text matched no canonical spelling in `domain` (omits untrusted raw text).
    UnknownIdentifierName {
        /// Closed identifier domain that refused the candidate spelling.
        domain: ChainErrorDomain,
    },
    /// Boundary `u8` wire code was reserved `0_u8` or outside `domain`'s declared nonzero range.
    UnrecognizedWireCode {
        /// Closed identifier domain that refused `wire_code`.
        domain: ChainErrorDomain,
        /// Unrecognized or reserved `0_u8` wire code.
        wire_code: u8,
    },
}

/// Closed concrete-independent failure disposition for post-admission [`super::ChainError`] (`1_u8..=4_u8`).
///
/// # Examples
///
/// ```
/// // Covers: XA-04, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-DISPOSITION-SINGLE-USE-RECOVERY-POLICY
/// // Contract: ChainDisposition round-trips canonical spellings and wire codes and permits single-use recovery solely on pre-effect dispositions.
/// // Arrange: all four ChainDisposition variants.
/// // Act: round-trip try_from_name and try_from_wire_code on ValueRefusal and check permits_single_use_recovery across all four variants.
/// // Assert: ValueRefusal round-trips ("value_refusal", 1_u8), pre-effect dispositions return true, and post-effect/in-flight dispositions return false.
/// use chain_port::error::{ChainDisposition, ChainErrorDomainAdmissionError};
///
/// // Arrange
/// let value_refusal = ChainDisposition::ValueRefusal;
///
/// // Act
/// let by_name = ChainDisposition::try_from_name(value_refusal.name())?;
/// let by_code = ChainDisposition::try_from_wire_code(value_refusal.wire_code())?;
///
/// // Assert
/// assert_eq!(value_refusal.name(), "value_refusal");
/// assert_eq!(value_refusal.wire_code(), 1_u8);
/// assert_eq!(by_name, value_refusal);
/// assert_eq!(by_code, value_refusal);
/// assert!(ChainDisposition::ValueRefusal.permits_single_use_recovery());
/// assert!(ChainDisposition::PreEffectFailure.permits_single_use_recovery());
/// assert!(!ChainDisposition::SettledPostEffectFailure.permits_single_use_recovery());
/// assert!(!ChainDisposition::AmbiguousInFlightFailure.permits_single_use_recovery());
/// # Ok::<(), ChainErrorDomainAdmissionError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainDisposition {
    /// Payload, receipt-form, scope, or service refusal with zero irreversible effect performed (`"value_refusal"`, wire code `1_u8`).
    ValueRefusal,
    /// Failure before an irreversible effect enters durable in-flight store custody (`"pre_effect_failure"`, wire code `2_u8`).
    PreEffectFailure,
    /// Observed failure after an external effect settled (`"settled_post_effect_failure"`, wire code `3_u8`).
    SettledPostEffectFailure,
    /// Failure while an irreversible external effect remains in flight and unsettled (`"ambiguous_in_flight_failure"`, wire code `4_u8`).
    AmbiguousInFlightFailure,
}

/// Two-arm boundary admission return type for [`ChainDisposition`].
pub type ChainDispositionAdmissionReturn = Result<ChainDisposition, ChainErrorDomainAdmissionError>;

/// Closed actionable safe-recovery guidance identifier structurally excluding any insecure protocol bypass (`1_u8..=6_u8`, `XA-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainSafeRecoveryAction {
    /// Inspect stage plan, holder scope, and adapter selection before retrying (`"inspect_plan_and_adapter_selection"`, wire code `1_u8`).
    InspectPlanAndAdapterSelection,
    /// Refresh healthy independent quorum RPC endpoints and retry within configured bounds (`"refresh_healthy_quorum_endpoints"`, wire code `2_u8`).
    RefreshHealthyQuorumEndpoints,
    /// Escalate divergent quorum state or invalid cryptographic proof for operator investigation (`"escalate_divergent_or_unproved_quorum"`, wire code `3_u8`).
    EscalateDivergentOrUnprovedQuorum,
    /// Wait for the settlement tier to advance to the required minimum finality tier (`"await_required_settlement_finality"`, wire code `4_u8`).
    AwaitRequiredSettlementFinality,
    /// Reconcile the durable idempotency record and active lease state before taking action (`"reconcile_idempotency_record"`, wire code `5_u8`).
    ReconcileIdempotencyRecord,
    /// Verify on-chain resource, account, or deployment state before submitting another query (`"verify_on_chain_resource_state"`, wire code `6_u8`).
    VerifyOnChainResourceState,
}

/// Two-arm boundary admission return type for [`ChainSafeRecoveryAction`].
pub type ChainSafeRecoveryActionAdmissionReturn =
    Result<ChainSafeRecoveryAction, ChainErrorDomainAdmissionError>;

/// Closed slot-category identifier classifying [`ChainReceiptSlot`] arms (`1_u8..=3_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainReceiptSlotKind {
    /// Named operation input slot (`"input"`, wire code `1_u8`).
    Input,
    /// Named operation output slot (`"output"`, wire code `2_u8`).
    Output,
    /// Named cross-slot relation (`"cross_slot"`, wire code `3_u8`).
    CrossSlot,
}

/// Two-arm boundary admission return type for [`ChainReceiptSlotKind`].
pub type ChainReceiptSlotKindAdmissionReturn =
    Result<ChainReceiptSlotKind, ChainErrorDomainAdmissionError>;

/// Closed-set slot descriptor uniting [`ChainInputSlot`], [`ChainOutputSlot`], and [`ChainCrossSlotRelation`] without untyped strings.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainReceiptSlot {
    /// Named operation input slot from [`crate::declaration`].
    Input(ChainInputSlot),
    /// Named operation output slot from [`crate::declaration`].
    Output(ChainOutputSlot),
    /// Named cross-slot relation from [`crate::declaration`].
    CrossSlot(ChainCrossSlotRelation),
}

/// Closed `2`-of-`3` read-quorum failure classification (`1_u8..=6_u8`, `XA-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainQuorumFailureKind {
    /// Fewer than `REQUIRED_QUORUM_AGREEMENT_COUNT` (`2`) endpoints agreed or configured count fell below `3` (`"insufficient_reachable_agreement"`, wire code `1_u8`).
    InsufficientReachableAgreement,
    /// Reachable endpoints disagreed on state at the same settlement reference (`"divergent_state_at_reference"`, wire code `2_u8`).
    DivergentStateAtReference,
    /// `Chain_PQ` `CT-JMT-512` state or `receipts_root_64B` event proof failed verification against the header (`"invalid_proof_against_header"`, wire code `3_u8`).
    InvalidProofAgainstHeader,
    /// Observed reference age strictly exceeded the configured `tau_soft` freshness ceiling (`"stale_beyond_tau_soft"`, wire code `4_u8`).
    StaleBeyondTauSoft,
    /// Prior settlement reference was superseded by a chain reorganization (`"reference_superseded_by_reorg"`, wire code `5_u8`).
    ReferenceSupersededByReorg,
    /// Observed settlement reference fell below the required minimum finality tier (`"insufficient_settlement_tier"`, wire code `6_u8`).
    InsufficientSettlementTier,
}

/// Two-arm boundary admission return type for [`ChainQuorumFailureKind`].
pub type ChainQuorumFailureKindAdmissionReturn =
    Result<ChainQuorumFailureKind, ChainErrorDomainAdmissionError>;

/// Closed family-level refusal classification for [`super::ChainRefusalDetail`] (`1_u8..=8_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainRefusalKind {
    /// Boundary receipt-form or declaration-schema refusal (`"receipt_form"`, wire code `1_u8`).
    ReceiptForm,
    /// Call targeted a chain member not selected by the active plan (`"unselected_member"`, wire code `2_u8`).
    UnselectedMember,
    /// Replay of a previously settled observed-service-settlement failure record (`"replayed_outcome"`, wire code `3_u8`).
    ReplayedOutcome,
    /// Another active lease fencing token holds the idempotency key (`"live_lease_conflict"`, wire code `4_u8`).
    LiveLeaseConflict,
    /// Retried idempotency key presented a different payload fingerprint (`"key_payload_mismatch"`, wire code `5_u8`).
    KeyPayloadMismatch,
    /// Single-use settled output was already claimed once and erased (`"already_claimed_output"`, wire code `6_u8`).
    AlreadyClaimedOutput,
    /// Requested operation, contract, namespace, or archive read exceeded holder scope (`"access_scope_violation"`, wire code `7_u8`).
    AccessScopeViolation,
    /// `2`-of-`3` quorum, proof, freshness, reorg, or finality-tier refusal (`"quorum_verification"`, wire code `8_u8`).
    QuorumVerification,
}

/// Two-arm boundary admission return type for [`ChainRefusalKind`].
pub type ChainRefusalKindAdmissionReturn = Result<ChainRefusalKind, ChainErrorDomainAdmissionError>;

/// Closed pre-fold service-declaration refusal classification for [`super::ServiceDeclarationRefusal`] (`1_u8..=7_u8`, `IC-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ServiceDeclarationFailureKind {
    /// Configured chain RPC endpoints could not be reached during pre-fold read (`"endpoint_unreachable"`, wire code `1_u8`).
    EndpointUnreachable,
    /// Endpoint TLS 1.3 profile failed `0-RTT`-rejecting hybrid or pinned verification (`"tls_profile_rejected"`, wire code `2_u8`).
    TlsProfileRejected,
    /// Observed remote chain ID disagreed with the declared chain member (`"chain_id_mismatch"`, wire code `3_u8`).
    ChainIdMismatch,
    /// Registry or adapter-registry contract principal binding was missing or width-mismatched (`"contract_binding_invalid"`, wire code `4_u8`).
    ContractBindingInvalid,
    /// Remote chain service violated declared release, hash-card, or capability policy (`"capability_policy_violation"`, wire code `5_u8`).
    CapabilityPolicyViolation,
    /// Pre-fold endpoint readiness failed the `2`-of-`3` quorum requirement (`"quorum_readiness_insufficient"`, wire code `6_u8`).
    QuorumReadinessInsufficient,
    /// Constructed service declaration violated a [`crate::declaration::ChainDeclarationError`] invariant (`"declaration_invariant_rejected"`, wire code `7_u8`).
    DeclarationInvariantRejected,
}

/// Two-arm boundary admission return type for [`ServiceDeclarationFailureKind`].
pub type ServiceDeclarationFailureKindAdmissionReturn =
    Result<ServiceDeclarationFailureKind, ChainErrorDomainAdmissionError>;

/// Narrowed single-use-eligible [`ChainInputSlot`] subset for infallible [`super::ChainRecoveredSingleUseInput::from_valid`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainSingleUseInputSlot {
    /// Sole `chain-port` input slot admitting borrowed single-use inspection (`"resource_estimation_target"`).
    ResourceEstimationTarget,
}

/// Narrowed `Base`-admitted [`protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor`] subset (`IC-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BaseAdmittedReleaseForm {
    /// Dual-stage release compatibility set admitted on Stage-1 `Base` (`"dual_stage"`).
    DualStage,
}

/// Narrowed pre-effect [`ChainDisposition`] subset admitting single-use recovery.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainPreEffectDisposition {
    /// Pre-effect value refusal (`"value_refusal"`).
    ValueRefusal,
    /// Pre-effect operational failure (`"pre_effect_failure"`).
    PreEffectFailure,
}

/// Narrowed post-effect and ambiguous-in-flight [`ChainDisposition`] subset forbidding single-use recovery.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainPostEffectDisposition {
    /// Observed failure after external settlement (`"settled_post_effect"`).
    SettledPostEffect,
    /// Ambiguous failure while an external effect remains in flight (`"ambiguous_in_flight"`).
    AmbiguousInFlight,
}

/// Narrowed [`ChainDisposition`] subset admitted on [`super::ChainRefusalDetail::ReplayedFailure`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainReplayDisposition {
    /// Replayed value refusal (`"value_refusal"`).
    ValueRefusal,
    /// Replayed pre-effect failure (`"pre_effect_failure"`).
    PreEffectFailure,
    /// Replayed settled post-effect failure (`"settled_post_effect_failure"`).
    SettledPostEffectFailure,
}

/// Secret-free closed invariant violation returned by boundary proof, quorum, service-declaration, and [`super::ChainError`] constructors.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainErrorInvariantViolation {
    /// A carried [`crate::ledger_views::SettlementReference`] disagreed with the declared `chain_identifier`.
    QuorumReferenceChainMismatch,
    /// Quorum endpoint counts were zero, out of order, or already satisfied `2`-of-`3` agreement (`XA-06`).
    QuorumEndpointCountsInconsistent,
    /// Divergent-state refusal supplied zero agreeing or zero dissenting endpoints (`XA-06`).
    QuorumDivergenceCountsInvalid,
    /// Proof-verification refusal targeted `Base` or a non-`CtMerkle512_4kV1` root (`XA-06`).
    QuorumProofRequiresChainPqCtMerkle,
    /// Staleness refusal had `tau_soft_seconds` outside `1..=86_400` or `observed_age_seconds <= tau_soft_seconds`.
    QuorumStalenessBoundsNotViolated,
    /// Reorg replacement reference equaled `superseded_reference` or crossed chains.
    QuorumReorgReplacementInvalid,
    /// Settlement reference already satisfied `required_minimum_tier`.
    QuorumSettlementTierAlreadySatisfied,
    /// Pre-fold [`super::ServiceDeclarationRefusal`] or endpoint/quorum proof violated declared invariants (`IC-05`).
    ServiceDeclarationInvariantInvalid,
    /// [`super::ChainCauseInput::MemberSource`] was constructed with `member: None`.
    MemberSourceRequiresChainIdentifier,
    /// [`super::ChainRefusalDetail`] kind was incompatible with the supplied [`ChainDisposition`].
    DispositionIncompatibleWithRefusal,
    /// `ReplayedFailure` carried `SettlementOutcomeKind::OutputProducts` instead of `ObservedServiceSettlement`.
    ReplayedFailureCarriesOutputProducts,
    /// `KeyPayloadMismatch` carried identical `recorded_fingerprint` and `presented_fingerprint`.
    KeyPayloadFingerprintsIdentical,
    /// `AccessScopeViolation` mismatched chain/principal widths or named a target admitted by `active_scope`.
    AccessScopeTargetAlreadyAdmitted,
    /// `QuorumVerification` `(member, operation)` disagreed with the carried [`super::ChainQuorumRefusal`].
    QuorumRefusalContextMismatch,
    /// Non-empty `unconsumed_single_use_inputs` was supplied with a post-effect or in-flight [`ChainDisposition`].
    SingleUseInputsForbiddenForDisposition,
    /// Non-empty `unconsumed_single_use_inputs` was supplied on `ReplayedFailure`.
    SingleUseInputsForbiddenOnReplayedFailure,
    /// Two entries in `unconsumed_single_use_inputs` carried the same [`ChainInputSlot`].
    DuplicateRecoveredSingleUseSlot,
}

/// Secret-free error returned by [`super::ChainError::keyed_digest`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChainErrorDigestError {
    /// Caller-supplied `context` exceeded [`protocol_products::deployment_identity::MAX_PRODUCT_DIGEST_CONTEXT_BYTES`].
    ContextExceedsMaximum {
        /// Actual byte length of `params.context`.
        actual_bytes: usize,
        /// Inclusive maximum permitted context byte length (`32_768`).
        max_bytes: usize,
    },
    /// Checked `u32` length conversion or `usize` transcript-capacity addition overflowed.
    TranscriptLengthOverflow,
    /// Upstream [`boundary_wrappers::secret_wrapper::SecretWrapper::keyed_digest`] refused the digest call.
    SecretWrapper(SecretWrapperError),
}
